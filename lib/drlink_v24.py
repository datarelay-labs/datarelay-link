#!/usr/bin/env python3
"""Data Relay Link v2.4 canonical CLI / Objects / Policy / Bundle helpers.

Authority: docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md
Public nouns and semantics in this module override legacy aliases.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import drlink_transitions as _transitions
from drlink_control_db import ControlPlaneError, NoOpMutation, reserve_public_port, utc_now_iso

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
_LOG = logging.getLogger(__name__)
_UNSET_JOB_TIMEOUT = object()
RESERVED_TOKENS = frozenset({"enabled", "disabled", "policy", "enforcement"})
# As the destination of a Remote Service these mean the host itself, never a Network Object.
THIS_HOST_NAMES = frozenset({"this-host", "this_host", "self"})

NETWORK_PUBLIC_TYPES = ("ip", "cidr", "fqdn")
NETWORK_STORE = {"ip": "host", "cidr": "network", "fqdn": "fqdn"}
NETWORK_DISPLAY = {
    "host": "IP",
    "network": "CIDR",
    "fqdn": "FQDN",
    "managed_endpoint": "Managed Host",
}

DESTINATION_UNREACHABLE_REASON = "Destination is currently unreachable from Relay Host."
DISABLED_OPERATOR_REASON = ""

SERVICE_TYPES = ("tcp", "udp", "fixed-tcp")
PERMISSIONS = (
    "host-info",
    "process-read",
    "file-read",
    "command-exec",
    "file-write",
    "file-upload",
    "file-download",
)
PERMISSION_TO_CAPS = {
    "host-info": ("list_hosts", "get_host", "get_system_info"),
    "process-read": ("list_processes",),
    "file-read": ("read_file",),
    "command-exec": ("exec",),
    "file-write": ("write_file", "delete_file"),
    "file-upload": ("upload_file",),
    "file-download": ("download_file",),
}
FILE_PERMISSIONS = frozenset(
    {"file-read", "file-write", "file-upload", "file-download"}
)
SERVER_SELF_TARGET = "server:self"
SERVER_SELF_REF_ID = "local"
TRUSTED_MANAGED_HOSTS_TARGET = "managed-hosts:trusted"
TRUSTED_MANAGED_HOSTS_KIND = "managed-hosts"
TRUSTED_MANAGED_HOSTS_REF_ID = "trusted"
MANAGED_HOST_GROUP_KIND = "managed-host-group"
EXECUTION_ENDED_KEY = "ai_execution_ended:"  # + client id: this host reported an approval before and has none now
MANAGED_HOST_GROUP_PREFIX = MANAGED_HOST_GROUP_KIND + ":"

CAP_TO_PERMISSION = {}
for _perm, _caps in PERMISSION_TO_CAPS.items():
    for _cap in _caps:
        CAP_TO_PERMISSION[_cap] = _perm


def capabilities_of(permission: str) -> list[str]:
    """The operations that need ``permission``, and the name itself for entries that carry it directly."""
    return sorted({permission, *PERMISSION_TO_CAPS.get(permission, ())})


POLICY_PLANES = ("remote", "internet", "ai")
POLICY_MODES = ("blacklist", "whitelist")

NORMAL_PORT_START, NORMAL_PORT_END = 6000, 6099
FIXED_PORT_START, FIXED_PORT_END = 6200, 6299

_ENDPOINT_ALLOC_LOCK = threading.Lock()
_AGENT_SYNCHRONIZE_LOCK_STATE = threading.local()

def _agent_synchronize_lock_held() -> bool:
    return int(getattr(_AGENT_SYNCHRONIZE_LOCK_STATE, "depth", 0) or 0) > 0

def _agent_synchronize_lock_enter() -> int:
    previous = int(getattr(_AGENT_SYNCHRONIZE_LOCK_STATE, "depth", 0) or 0)
    _AGENT_SYNCHRONIZE_LOCK_STATE.depth = previous + 1
    return previous

def _agent_synchronize_lock_restore(previous: int) -> None:
    _AGENT_SYNCHRONIZE_LOCK_STATE.depth = int(previous)

V2_SCHEMA_SQL = r"""
CREATE TABLE IF NOT EXISTS access_policies (
  plane TEXT PRIMARY KEY,
  mode TEXT,
  enforcement TEXT NOT NULL DEFAULT 'enabled',
  row_version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_objects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  type TEXT NOT NULL,
  port INTEGER NOT NULL,
  application TEXT CHECK(application IS NULL OR (type = 'tcp' AND application IN ('tcp','http','https'))),
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_group_members (
  group_id TEXT NOT NULL,
  service_object_id TEXT NOT NULL,
  PRIMARY KEY (group_id, service_object_id),
  FOREIGN KEY (group_id) REFERENCES service_groups(id) ON DELETE CASCADE,
  FOREIGN KEY (service_object_id) REFERENCES service_objects(id)
);

CREATE TABLE IF NOT EXISTS permission_objects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permission_object_members (
  permission_object_id TEXT NOT NULL,
  permission TEXT NOT NULL,
  PRIMARY KEY (permission_object_id, permission),
  FOREIGN KEY (permission_object_id) REFERENCES permission_objects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS permission_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permission_group_members (
  group_id TEXT NOT NULL,
  permission_object_id TEXT NOT NULL,
  PRIMARY KEY (group_id, permission_object_id),
  FOREIGN KEY (group_id) REFERENCES permission_groups(id) ON DELETE CASCADE,
  FOREIGN KEY (permission_object_id) REFERENCES permission_objects(id)
);

CREATE TABLE IF NOT EXISTS rule_service_refs (
  rule_id TEXT NOT NULL,
  ref_kind TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  PRIMARY KEY (rule_id, ref_kind, ref_id),
  FOREIGN KEY (rule_id) REFERENCES policy_rules(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_policy_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled INTEGER NOT NULL DEFAULT 1,
  source_identity_id TEXT,
  destination_ref_kind TEXT,
  destination_ref_id TEXT,
  permission_ref_kind TEXT,
  permission_ref_id TEXT,
  description TEXT NOT NULL DEFAULT '',
  job_timeout_seconds INTEGER,
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Canonical path constraints for AI file capabilities.
-- Bound through public v2.4 CLI / Wizard / ConfigurationBundle (paths field)
-- and enforced by authorize_ai_capability_v24. Missing scopes fail closed for
-- file capabilities (no unrestricted filesystem default).
CREATE TABLE IF NOT EXISTS ai_policy_path_scopes (
  rule_id TEXT NOT NULL,
  pattern TEXT NOT NULL,
  PRIMARY KEY (rule_id, pattern),
  FOREIGN KEY (rule_id) REFERENCES ai_policy_rules(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS remote_service_meta (
  service_id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'HEALTHY',
  pool_class TEXT NOT NULL DEFAULT 'normal',
  service_object_id TEXT,
  destination_name TEXT,
  destination_client_id TEXT,
  pending_allocation INTEGER NOT NULL DEFAULT 0,
  delete_pending INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '',
  runtime_verified INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (service_id) REFERENCES published_services(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS agent_remote_services (
  name TEXT PRIMARY KEY,
  destination TEXT NOT NULL,
  destination_client_id TEXT,
  service_object TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'DEGRADED',
  endpoint_host TEXT,
  endpoint_port INTEGER,
  public_hostname TEXT,
  pending_allocation INTEGER NOT NULL DEFAULT 1,
  delete_pending INTEGER NOT NULL DEFAULT 0,
  pool_class TEXT NOT NULL DEFAULT 'normal',
  reason TEXT NOT NULL DEFAULT '',
  runtime_verified INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

-- Server operator requests are typed, host-bound and never executable shell input.
CREATE TABLE IF NOT EXISTS managed_remote_service_requests (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  name TEXT NOT NULL COLLATE NOCASE,
  operation TEXT NOT NULL CHECK(operation IN ('set','delete')),
  desired_json TEXT NOT NULL,
  expected_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('PENDING','APPLIED','FAILED')),
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  completed_at TEXT,
  FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
);
-- one_pending_managed_remote_service is created by ensure_partial_unique_index().

-- The Server epoch identifies one lifetime of the Server database. A restore rotates it, so a
-- request id an Agent still holds from an earlier lifetime can be recognised and kept as history.
CREATE TABLE IF NOT EXISTS managed_remote_service_agent_capabilities (
  client_id TEXT PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
  capabilities_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS server_epoch (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  epoch TEXT NOT NULL
);

-- A receipt is saved before application. Lost acknowledgements must not replay
-- an old operator request over a later local edit.
CREATE TABLE IF NOT EXISTS agent_remote_service_request_receipts (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK(status IN ('STARTED','APPLIED','FAILED')),
  reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS agent_object_catalog (
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  payload TEXT NOT NULL,
  synced_at TEXT NOT NULL,
  PRIMARY KEY (kind, name)
);
"""


def _new_id(prefix: str) -> str:
    return "%s_%s" % (prefix, secrets.token_hex(8))


def validate_public_name(value: str, kind: str = "Name") -> str:
    text = str(value or "").strip()
    if not text:
        raise ControlPlaneError("%s is required" % kind)
    if text.lower() in RESERVED_TOKENS:
        raise ControlPlaneError(
            "%s '%s' is a reserved command token.\n\nNo changes were applied." % (kind, text)
        )
    if not NAME_RE.fullmatch(text):
        raise ControlPlaneError(
            "%s must start with a letter and may contain letters, digits, '.', '_' and '-'"
            % kind
        )
    return text


def _cross_kind_name_taken_error(name: str, creating_kind: str, conflicting_kind: str) -> str:
    return (
        "ERROR:\nPublic name '%s' is already used by a %s.\n\n"
        "%s and %s names must be unique across that selector namespace.\n\n"
        "No changes were applied."
        % (name, conflicting_kind, creating_kind, conflicting_kind)
    )


def _ambiguous_public_name_error(name: str, object_kind: str, group_kind: str) -> str:
    return (
        "ERROR:\nPublic name '%s' is ambiguous because both a %s and a %s exist.\n\n"
        "Rename or remove one of them so the selector is unique.\n\n"
        "No changes were applied."
        % (name, object_kind, group_kind)
    )


def assert_network_public_name_available(plane_db, name: str, *, creating: str) -> None:
    """Reject create when the paired Network Object/Group namespace already owns ``name``."""
    if name.lower() in THIS_HOST_NAMES:
        raise ControlPlaneError(
            "ERROR:\nThe name '%s' is reserved: as the destination of a Remote Service it means the Managed Host itself.\n\n"
            "Choose another name.\n\nNo changes were applied." % name)
    if creating == "object":
        if plane_db.get_object_group(name):
            raise ControlPlaneError(
                _cross_kind_name_taken_error(name, "Network Object", "Network Group")
            )
    elif creating == "group":
        if plane_db.get_object(name):
            raise ControlPlaneError(
                _cross_kind_name_taken_error(name, "Network Group", "Network Object")
            )
    else:
        raise ValueError("creating must be 'object' or 'group'")


def assert_service_public_name_available(plane_db, name: str, *, creating: str) -> None:
    if creating == "object":
        if get_service_group(plane_db, name):
            raise ControlPlaneError(
                _cross_kind_name_taken_error(name, "Service Object", "Service Group")
            )
    elif creating == "group":
        if get_service_object(plane_db, name):
            raise ControlPlaneError(
                _cross_kind_name_taken_error(name, "Service Group", "Service Object")
            )
    else:
        raise ValueError("creating must be 'object' or 'group'")


def assert_permission_public_name_available(plane_db, name: str, *, creating: str) -> None:
    if creating == "object":
        if get_permission_group(plane_db, name):
            raise ControlPlaneError(
                _cross_kind_name_taken_error(name, "Permission Object", "Permission Group")
            )
    elif creating == "group":
        if get_permission_object(plane_db, name):
            raise ControlPlaneError(
                _cross_kind_name_taken_error(name, "Permission Group", "Permission Object")
            )
    else:
        raise ValueError("creating must be 'object' or 'group'")


def resolve_service_ref(plane_db, token: str) -> tuple[str, sqlite3.Row]:
    """Resolve a Service public selector; fail closed on Object/Group ambiguity."""
    text = str(token or "").strip()
    sobj = get_service_object(plane_db, text)
    sgrp = get_service_group(plane_db, text)
    if sobj is not None and sgrp is not None:
        raise ControlPlaneError(
            _ambiguous_public_name_error(text, "Service Object", "Service Group")
        )
    if sobj is not None:
        return "service_object", sobj
    if sgrp is not None:
        return "service_group", sgrp
    raise ControlPlaneError(
        cli_error(
            "Service '%s' was not found." % token,
            expected="  Service Object\n  Service Group",
            next_step="Use:\n  show service-objects\n  show service-groups",
        )
    )


def resolve_permission_ref(plane_db, token: str) -> tuple[str, sqlite3.Row]:
    """Resolve a Permission public selector; fail closed on Object/Group ambiguity."""
    text = str(token or "").strip()
    pobj = get_permission_object(plane_db, text)
    pgrp = get_permission_group(plane_db, text)
    if pobj is not None and pgrp is not None:
        raise ControlPlaneError(
            _ambiguous_public_name_error(text, "Permission Object", "Permission Group")
        )
    if pobj is not None:
        return "permission_object", pobj
    if pgrp is not None:
        return "permission_group", pgrp
    raise ControlPlaneError(
        cli_error(
            "Permission '%s' was not found." % token,
            expected="  Permission Object name\n  Permission Group name",
            next_step=(
                "A Rule's permission takes the NAME of a Permission Object or Group, not a "
                "permission atom. List them (read-only):\n"
                "  show permission-objects\n  show permission-groups\n"
                "Create one with: set permission-object"
            ),
        )
    )


def _mark_legacy_requests_delivered(conn: sqlite3.Connection) -> int:
    """Delivery was not tracked before: a request already pending may be at the Agent."""
    from drlink_control_db import ConnectionWriter

    with ConnectionWriter(conn).batch():
        return conn.execute(
            "UPDATE managed_remote_service_requests SET delivered_at='LEGACY' WHERE status='PENDING'"
        ).rowcount


def ensure_v2_schema(conn: sqlite3.Connection) -> None:
    from drlink_control_db import ConnectionWriter

    with ConnectionWriter(conn).batch():
        _ensure_v2_schema_in_batch(conn)


def _ensure_v2_schema_in_batch(conn: sqlite3.Connection) -> None:
    from drlink_control_db import ensure_partial_unique_index, execute_schema_script

    execute_schema_script(conn, V2_SCHEMA_SQL)
    ensure_partial_unique_index(
        conn,
        "one_pending_managed_remote_service",
        "managed_remote_service_requests",
        (("client_id", None), ("name", None)),
        "{r}status = 'PENDING'",
    )
    service_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(service_objects)")}
    if "application" not in service_cols:
        conn.execute("ALTER TABLE service_objects ADD COLUMN application TEXT "
                     "CHECK(application IS NULL OR (type = 'tcp' AND application IN ('tcp','http','https')))")
    published_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(published_services)")}
    if "public_hostname" not in published_cols:
        conn.execute("ALTER TABLE published_services ADD COLUMN public_hostname TEXT")
    # A pending FQDN reservation is never an enabled legacy port publication.
    # This database constraint also fences older reconciliation writers.
    if "publication_mode" not in published_cols:
        conn.execute("ALTER TABLE published_services ADD COLUMN publication_mode TEXT "
                     "NOT NULL DEFAULT 'port' CHECK(publication_mode='port' OR "
                     "(publication_mode='fqdn' AND public_port IS NULL AND enabled=0 "
                     "AND public_hostname IS NOT NULL AND length(public_hostname)>0))")
    if "publication_intent_json" not in published_cols:
        conn.execute("ALTER TABLE published_services ADD COLUMN publication_intent_json TEXT")
    ensure_partial_unique_index(
        conn,
        "published_services_public_hostname_unique",
        "published_services",
        (("public_hostname", "NOCASE"),),
        "{r}public_hostname IS NOT NULL AND {r}released = 0",
    )
    import drlink_rule_expiry

    drlink_rule_expiry.ensure_expiry_schema(conn)
    # NULL is a legacy singleton binding, never a wildcard account grant.
    ai_rule_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(ai_policy_rules)")}
    if "execution_json" not in ai_rule_cols:
        conn.execute("ALTER TABLE ai_policy_rules ADD COLUMN execution_json TEXT")
    if "execution_carried" not in ai_rule_cols:
        # 1: from before approvals existed; means the approved default account of the host (activate_uei_global_cutover).
        conn.execute("ALTER TABLE ai_policy_rules ADD COLUMN execution_carried INTEGER NOT NULL DEFAULT 0")
    if "job_timeout_seconds" not in ai_rule_cols:
        conn.execute("ALTER TABLE ai_policy_rules ADD COLUMN job_timeout_seconds INTEGER")
    # Additive identity column for Managed Host Remote Service destinations.
    meta_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(remote_service_meta)")}
    if "destination_client_id" not in meta_cols:
        conn.execute("ALTER TABLE remote_service_meta ADD COLUMN destination_client_id TEXT")
    if "runtime_verified" not in meta_cols:
        conn.execute(
            "ALTER TABLE remote_service_meta ADD COLUMN runtime_verified INTEGER NOT NULL DEFAULT 0"
        )
    agent_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(agent_remote_services)")}
    if "public_hostname" not in agent_cols:
        conn.execute("ALTER TABLE agent_remote_services ADD COLUMN public_hostname TEXT")
    if "destination_client_id" not in agent_cols:
        conn.execute("ALTER TABLE agent_remote_services ADD COLUMN destination_client_id TEXT")
    if "runtime_verified" not in agent_cols:
        conn.execute(
            "ALTER TABLE agent_remote_services ADD COLUMN runtime_verified INTEGER NOT NULL DEFAULT 0"
        )
    if "enrollment_seed" not in agent_cols:
        conn.execute("ALTER TABLE agent_remote_services ADD COLUMN enrollment_seed INTEGER NOT NULL DEFAULT 0")
    request_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(managed_remote_service_requests)")}
    if "delivered_at" not in request_cols:
        conn.execute("ALTER TABLE managed_remote_service_requests ADD COLUMN delivered_at TEXT")
        _mark_legacy_requests_delivered(conn)
    if "cancel_requested_at" not in request_cols:
        conn.execute("ALTER TABLE managed_remote_service_requests ADD COLUMN cancel_requested_at TEXT")
    if "agent_history" not in request_cols:
        # O3: what the Agent reported after the Server had already finalized the request.
        conn.execute("ALTER TABLE managed_remote_service_requests ADD COLUMN agent_history TEXT")
    if "ref_versions" not in request_cols:
        conn.execute("ALTER TABLE managed_remote_service_requests ADD COLUMN ref_versions TEXT")
    if "effect_applied_at" not in request_cols:
        conn.execute("ALTER TABLE managed_remote_service_requests ADD COLUMN effect_applied_at TEXT")
    receipt_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(agent_remote_service_request_receipts)")}
    for col in ("epoch", "desired_hash", "acked_at", "detail"):
        if col not in receipt_cols:
            conn.execute("ALTER TABLE agent_remote_service_request_receipts ADD COLUMN " + col + " TEXT")
    from drlink_control_db import ConnectionWriter

    with ConnectionWriter(conn).batch():
        now = utc_now_iso()
        # Publication CAS also needs an epoch on a fresh authenticated
        # catalog without performing a configuration write during a read.
        if conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone() is None:
            conn.execute("INSERT INTO server_epoch(id,epoch) VALUES(1,?)", (secrets.token_hex(8),))
        # Remote Access without a policy denies. A database from before that rule keeps the access it had, and says so.
        if conn.execute("SELECT 1 FROM system_meta WHERE key='remote_access_denies_by_default'").fetchone() is None:
            conn.execute("INSERT INTO system_meta(key,value) VALUES ('remote_access_denies_by_default','1')")
            conn.execute("UPDATE access_policies SET enforcement='bypassed', row_version=row_version+1, updated_at=? "
                         "WHERE plane='remote' AND (enforcement='disabled' OR mode IS NULL AND enforcement='enabled')", (now,))
        for plane in POLICY_PLANES:
            row = conn.execute("SELECT plane FROM access_policies WHERE plane = ?", (plane,)).fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO access_policies(plane, mode, enforcement, row_version, updated_at) "
                    "VALUES (?, NULL, 'enabled', 1, ?)",
                    (plane, now),
                )
        # Common service objects for a new catalog. Later the catalog is the operator's, an empty one too.
        seeded = conn.execute("SELECT 1 FROM system_meta WHERE key='service_objects_seeded'").fetchone()
        if seeded is None:
            conn.execute("INSERT INTO system_meta(key,value) VALUES ('service_objects_seeded','1')")
        if seeded is None and conn.execute("SELECT 1 FROM service_objects LIMIT 1").fetchone() is None:
            seeds = (
                ("ssh", "tcp", 22),
                ("http", "tcp", 80),
                ("https", "tcp", 443),
                ("rdp", "tcp", 3389),
                ("postgres", "tcp", 5432),
            )
            for name, stype, port in seeds:
                conn.execute(
                    "INSERT OR IGNORE INTO service_objects"
                    "(id, name, type, port, application, description, row_version, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, '', 1, ?, ?)",
                    (_new_id("sobj"), name, stype, port, name if name in ("http", "https") else "tcp", now, now),
                )


def _commit_if_autonomous(plane_db) -> None:
    """Never COMMIT an outer Bundle / batch transaction from a nested helper."""
    commit = getattr(plane_db, "commit_if_autonomous", None)
    if callable(commit):
        commit()


def _agent_mgmt_effects(plane_db) -> list:
    effects = getattr(plane_db, "_agent_mgmt_side_effects", None)
    if effects is None:
        plane_db._agent_mgmt_side_effects = []
        effects = plane_db._agent_mgmt_side_effects
    return effects


def _record_agent_mgmt_effect(plane_db, effect: dict) -> None:
    item = dict(effect or {})
    if not item.get("op") or not item.get("name"):
        return
    _agent_mgmt_effects(plane_db).append(item)


def _record_agent_mgmt_create(plane_db, name: str, *, root: Optional[str] = None) -> None:
    _record_agent_mgmt_effect(plane_db, {"op": "create-rs", "name": name, "root": root})


def _clear_agent_mgmt_side_effects(plane_db) -> None:
    plane_db._agent_mgmt_side_effects = []


def _agent_remote_service_mgmt_snapshot(
    plane_db,
    row,
    *,
    root: Optional[str] = None,
    host_name: str = "",
) -> dict:
    """Capture Server-restorable fields from a local Agent Remote Service row."""
    name = str(row["name"])
    destination = str(row["destination"] or "")
    destination_client_id = str(_row_get(row, "destination_client_id") or "").strip() or None
    service = str(row["service_object"] or "")
    enabled = bool(row["enabled"])
    pool_class = str(row["pool_class"] or "normal")
    endpoint_port = row["endpoint_port"]
    status = str(row["status"] or "").upper()
    host = str(host_name or "").strip()
    dest_l = destination.lower()
    host_l = host.lower()
    if dest_l in ("this-host", "this_host", "self") or (host_l and dest_l == host_l):
        target_mode = "self"
        target_host = "127.0.0.1"
        destination = host or destination
    else:
        target_mode = "routed"
        target_host = destination
        if destination_client_id:
            inventory = _managed_host_inventory_by_client_id(plane_db, destination_client_id)
            if inventory:
                resolved, _reason = _runtime_target_for_managed_host(inventory)
                if resolved:
                    target_host = resolved
                destination = str(inventory.get("name") or destination)
                identity = load_agent_identity(root or getattr(plane_db, "root", None))
                self_id = str(identity.get("machine_id") or "").strip()
                if self_id and self_id == destination_client_id:
                    target_mode = "self"
                    target_host = "127.0.0.1"
        else:
            obj = None
            try:
                found = plane_db.get_object(destination) if hasattr(plane_db, "get_object") else None
                obj = dict(found) if found is not None else None
            except Exception:
                obj = None
            if obj and obj.get("type") in ("host", "fqdn"):
                vals = plane_db._object_values(obj["id"]) if hasattr(plane_db, "_object_values") else []
                if vals:
                    target_host = vals[0]
            elif obj and obj.get("type") == "managed_endpoint":
                cid = obj.get("client_id") or _managed_host_client_id_from_name(plane_db, destination)
                destination_client_id = str(cid) if cid else None
                inventory = (
                    _managed_host_inventory_by_client_id(plane_db, destination_client_id)
                    if destination_client_id
                    else None
                )
                identity = load_agent_identity(root or getattr(plane_db, "root", None))
                self_id = str(identity.get("machine_id") or "").strip()
                if destination_client_id and self_id and destination_client_id == self_id:
                    target_mode = "self"
                    target_host = "127.0.0.1"
                elif inventory:
                    resolved, _reason = _runtime_target_for_managed_host(inventory)
                    target_host = resolved or destination
                else:
                    target_host = destination
            else:
                catalog = plane_db.conn.execute(
                    "SELECT payload FROM agent_object_catalog WHERE kind = 'network-object' AND name = ? COLLATE NOCASE",
                    (destination,),
                ).fetchone()
                if catalog:
                    try:
                        payload = json.loads(catalog["payload"] or "{}")
                    except (TypeError, ValueError):
                        payload = {}
                    vals = [str(v) for v in (payload.get("values") or []) if v not in (None, "")]
                    if vals:
                        target_host = vals[0]
                    if str(payload.get("type") or "").lower() == "managed_endpoint" and payload.get("client_id"):
                        destination_client_id = str(payload["client_id"])
    sobj = get_service_object(plane_db, service)
    target_port = int(sobj["port"]) if sobj else 0
    # Prefer synchronized Server catalog over local seeded Service Objects.
    catalog = plane_db.conn.execute(
        "SELECT payload FROM agent_object_catalog WHERE kind = 'service-object' AND name = ? COLLATE NOCASE",
        (service,),
    ).fetchone()
    if catalog:
        try:
            payload = json.loads(catalog["payload"] or "{}")
            target_port = int(payload.get("port") or target_port or 0)
        except (TypeError, ValueError):
            pass
    elif not sobj:
        target_port = 0
    return {
        "name": name,
        "root": root,
        "destination": destination,
        "destination_client_id": destination_client_id,
        "service": service,
        "enabled": enabled,
        "pool_class": pool_class,
        "target_host": target_host,
        "target_port": target_port,
        "target_mode": target_mode,
        "endpoint_port": endpoint_port,
        "public_hostname": _row_get(row, "public_hostname") or "",
        # Compensation/replay must not invent verification from persisted HEALTHY.
        "runtime_verified": bool(_row_get(row, "runtime_verified")),
    }


def _pending_web_version(record):
    return {"id": record["id"], "generation": record["generation"]} if record else {"id": None, "generation": None}


def _pending_web_restore_fields(record):
    """Restore desired state and assigned name, not a released publication ID."""
    if not record or not record.get("destination") or not record.get("service"):
        raise ControlPlaneError("Cannot restore incomplete pending FQDN definition")
    fields = {"destination": record["destination"], "service": record["service"],
              "enabled": record["desired_enabled"], "application": record["application"],
              "public_scheme": record["public_scheme"], "tls_mode": record["tls_mode"]}
    if record["hostname_intent"] == "auto":
        fields.update(hostname="auto", assigned_hostname=record["public_hostname"])
    else:
        fields["hostname"] = record["public_hostname"]
    return fields


def _pending_web_desired(record):
    if record is None:
        return None
    from frp_hostname import WEB_ORIGIN_FIELDS
    return {**{key: record[key] for key in ("destination", "service", "desired_enabled",
            "application", "public_scheme", "tls_mode", "hostname_intent", "public_hostname")},
            **{k:record[k] for k in WEB_ORIGIN_FIELDS if record.get(k) is not None}}


def _record_pending_web_ack(plane_db, name, epoch, prior, result, *, cancel, prior_selector=None):
    """Journal authenticated acknowledgment before any projection refresh can fail."""
    import drlink_mgmt_sync as mgmt
    try:
        if not isinstance(result, dict) or str(result.get("name", "")).casefold() != name.casefold():
            raise ValueError("wrong acknowledgment name")
        if cancel:
            if not prior or result.get("state") != "CANCELLED" or result.get("id") != prior["id"]:
                raise ValueError("invalid cancellation acknowledgment")
            after = None
        else:
            after = mgmt._parse_expected_publication_version(
                {"id": result.get("id"), "generation": result.get("generation")})
            if (after["id"] is None or result.get("server_epoch") != epoch
                    or result.get("state") != "PENDING_INGRESS" or result.get("publication_mode") != "fqdn"
                    or "public_port" not in result or result["public_port"] is not None
                    or (not prior and after["generation"] != 1)
                    or (prior and (after["id"] != prior["id"]
                        or after["generation"] not in (prior["generation"], prior["generation"] + 1)))):
                raise ValueError("invalid reservation acknowledgment")
            if prior and after == _pending_web_version(prior):
                return after  # authoritative no-op; never undo an unchanged write
    except (ValueError, KeyError, TypeError, ControlPlaneError) as exc:
        _record_agent_mgmt_effect(plane_db, {"op":"ambiguous-web", "name":name, "root":plane_db.root})
        raise mgmt.MgmtAmbiguousWriteError("Pending FQDN acknowledgment could not be verified; review Server state.") from exc
    _record_agent_mgmt_effect(plane_db, {"op":"pending-web", "name":name, "root":plane_db.root,
        "epoch":epoch, "prior":dict(prior) if prior else None, "prior_selector":prior_selector,
        "after":after if after else _pending_web_version(None)})
    return after


def _compensate_pending_web_effect(mgmt, item, *, root=None):
    """Only compensate the version acknowledged by this operation.

    A cancellation can restore the exact desired FQDN but creates a fresh
    publication identity. Never overwrite a later operator's reservation.
    """
    name, epoch = item["name"], item["epoch"]
    catalog = mgmt.fetch_server_catalog(root=root)
    actual_epoch, records = mgmt.pending_web_catalog_records(catalog)
    current = next((r for r in records if r["name"].casefold() == name.casefold()), None)
    if actual_epoch != epoch or _pending_web_version(current) != item["after"]:
        raise ControlPlaneError("PUBLICATION_CONFLICT: pending FQDN changed after acknowledgment")
    if any(str(r.get("name", "")).casefold() == name.casefold() for r in catalog.get("ownedRemoteServices", [])):
        raise ControlPlaneError("PUBLICATION_CONFLICT: port publication now owns this name")
    expected = item["after"]
    prior = item["prior"]
    if prior:
        selector = mgmt.pending_web_selector_review(catalog,prior["destination"],prior["service"])
        if not item.get("prior_selector") or selector != item["prior_selector"]:
            raise ControlPlaneError("PUBLICATION_CONFLICT: prior FQDN selector changed; cannot restore previous binding")
        from frp_hostname import WEB_ORIGIN_FIELDS
        origin_args = ({"origin_fields":{k:prior.get(k) for k in WEB_ORIGIN_FIELDS}}
                       if any(k in prior or k in (current or {}) for k in WEB_ORIGIN_FIELDS) else {})
        mgmt.reserve_pending_web_on_server(root=root, name=name,
            expected_publication_version=expected, expected_server_epoch=epoch, expected_selector=selector,
            **origin_args, **_pending_web_restore_fields(prior))
    elif current:
        from frp_hostname import WEB_ORIGIN_FIELDS
        mgmt.cancel_pending_web_on_server(root=root, name=name,
            expected_publication_version=expected, expected_server_epoch=epoch,
            origin_contract=any(k in current for k in WEB_ORIGIN_FIELDS))
    refreshed = mgmt.fetch_server_catalog(root=root)
    restored_epoch, records = mgmt.pending_web_catalog_records(refreshed)
    restored = next((r for r in records if r["name"].casefold() == name.casefold()), None)
    if restored_epoch != epoch or _pending_web_desired(restored) != _pending_web_desired(prior):
        raise ControlPlaneError("Pending FQDN compensation could not verify restored desired state")


def _compensate_agent_mgmt_effect(mgmt, item: dict, *, root: Optional[str] = None) -> None:
    name = str(item.get("name") or "").strip()
    if not name:
        return
    op = str(item.get("op") or "")
    effect_root = item.get("root") or root
    if op == "ambiguous-web":
        raise ControlPlaneError("Pending FQDN write outcome is unknown; synchronize and review before retrying")
    if op == "pending-web":
        _compensate_pending_web_effect(mgmt, item, root=effect_root)
        return
    if op == "ambiguous-port":
        raise ControlPlaneError("Reviewed port write outcome unknown; no automatic compensation of an unowned version")
    if op == "reviewed-port":
        catalog=mgmt.fetch_server_catalog(root=effect_root)
        epoch,current=mgmt.reviewed_port_record(catalog,name)
        if epoch!=item["epoch"] or mgmt.reviewed_port_version(current)!=item["after"]:
            raise ControlPlaneError("PUBLICATION_CONFLICT: reviewed port changed after acknowledgment")
        prior=item["prior"]
        if prior:
            selector=mgmt.pending_web_selector_review(catalog,prior["destination"],prior["service"],allow_fixed=True)
            if selector!=item["prior_selector"]:
                raise ControlPlaneError("PUBLICATION_CONFLICT: prior port selector changed; cannot restore previous binding")
            mgmt.reviewed_port_upsert(effect_root,name,epoch,item["after"],selector,prior,exact=True)
        elif current:
            mgmt.reviewed_port_delete(effect_root,name,epoch,item["after"])
        restored_epoch,restored=mgmt.reviewed_port_record(mgmt.fetch_server_catalog(root=effect_root),name)
        if restored_epoch!=epoch or mgmt.reviewed_port_definition(restored)!=mgmt.reviewed_port_definition(prior):
            raise ControlPlaneError("Reviewed port compensation could not verify restored definition")
        return
    if op == "create-rs":
        mgmt.delete_remote_service_on_server(root=effect_root, name=name)
        return
    if op in ("update-rs", "delete-rs"):
        endpoint_port = item.get("endpoint_port")
        mgmt.upsert_remote_service_on_server(
            root=effect_root,
            name=name,
            destination=str(item.get("destination") or name),
            destination_client_id=item.get("destination_client_id"),
            service=str(item.get("service") or ""),
            enabled=bool(item.get("enabled", True)),
            pool_class=str(item.get("pool_class") or "normal"),
            target_host=str(item.get("target_host") or "127.0.0.1"),
            target_port=int(item.get("target_port") or 0),
            target_mode=str(item.get("target_mode") or "self"),
            # An empty name takes a name away that the failed change had given.
            public_hostname=str(item.get("public_hostname") or ""),
            preserve_endpoint_port=int(endpoint_port) if endpoint_port is not None else None,
            runtime_verified=bool(item.get("runtime_verified", False)),
        )
        return


def reconcile_agent_mgmt_side_effects(
    plane_db, *, root: Optional[str] = None, keep_names: Optional[list] = None
) -> dict:
    """Reverse Server Remote Service side effects after local rollback.

    Returns {"ok": bool, "compensated": [names], "failures": [messages]}.
    """
    effects = list(getattr(plane_db, "_agent_mgmt_side_effects", None) or [])
    plane_db._agent_mgmt_side_effects = []
    keep = {str(n).lower() for n in (keep_names or []) if n}
    report = {"ok": True, "compensated": [], "failures": []}
    if not effects:
        return report
    try:
        import drlink_mgmt_sync as mgmt
    except Exception as exc:
        report["ok"] = False
        report["failures"].append("management sync unavailable: %s" % exc)
        return report
    # Compensate newest effects first so UPDATE then CREATE of same name is safe.
    for item in reversed(effects):
        name = str(item.get("name") or "").strip()
        if not name or name.lower() in keep:
            continue
        op = str(item.get("op") or "")
        if op not in ("create-rs", "update-rs", "delete-rs", "pending-web", "ambiguous-web", "reviewed-port", "ambiguous-port"):
            continue
        try:
            _compensate_agent_mgmt_effect(mgmt, item, root=root)
            report["compensated"].append("%s:%s" % (op, name))
        except Exception as exc:
            report["ok"] = False
            report["failures"].append("%s %s: %s" % (op, name, exc))
    if any(item.get("op") in ("pending-web", "ambiguous-web") for item in effects):
        # Compensation may advance the Server generation or recreate a
        # cancelled identity. Replace the rolled-back cache with signed truth.
        try:
            catalog = mgmt.fetch_server_catalog(root=root or plane_db.root)
            mgmt.pending_web_catalog_records(catalog)
            mgmt.refresh_pending_web_projection(plane_db, catalog)
        except Exception as exc:
            report["ok"] = False
            report["failures"].append("pending FQDN projection refresh: %s" % exc)
    return report


def raise_agent_mgmt_activation_failure(
    plane_db,
    *,
    root: Optional[str] = None,
    cause: Optional[BaseException] = None,
    local_restored: bool = True,
) -> None:
    """Raise a truthful activation failure after attempting Server compensation."""
    report = reconcile_agent_mgmt_side_effects(plane_db, root=root)
    if report.get("ok"):
        if local_restored:
            raise ControlPlaneError(
                "ERROR:\nRuntime activation failed.\n\n"
                "Previous configuration was restored.\n"
                "No configuration changes remain active."
            ) from cause
        raise ControlPlaneError(
            "ERROR:\nRuntime activation failed.\n\n"
            "Server Remote Service compensation completed, but local runtime "
            "activation did not succeed."
        ) from cause
    details = "\n".join("  %s" % f for f in (report.get("failures") or []) ) or "  unknown"
    raise ControlPlaneError(
        "ERROR:\nRuntime activation failed.\n\n"
        "PARTIAL: Server Remote Service state could not be fully restored.\n"
        "RECOVERY_REQUIRED\n\n"
        "Compensation failures:\n%s\n\n"
        "Run:\n  system diagnostics" % details
    ) from cause


def cli_error(what: str, expected: str = "", next_step: str = "", applied: bool = False) -> str:
    lines = ["ERROR:", what, ""]
    if expected:
        lines.extend(["Expected:", expected, ""])
    lines.append("No changes were applied." if not applied else "Changes may remain active.")
    if next_step:
        lines.extend(["", next_step])
    return "\n".join(lines)


def role_error_server_resource(resource: str) -> str:
    return cli_error(
        "%s is managed on the DRLink Server." % resource,
        next_step="Run this command on the DRLink Server.",
    )


def role_error_agent_resource(resource: str = "Remote Service") -> str:
    return cli_error(
        "%s is managed from the DRLink Agent Host." % resource,
        next_step="Run this command on the Agent Host that will own the Remote Service.",
    )


def _macos_agent_state_roots(root: Optional[str] = None) -> list[Path]:
    """macOS Agent state lives under Application Support, not /etc/frp."""
    roots: list[Path] = []
    env = str(os.environ.get("FRP_MACOS_STATE_ROOT") or "").strip()
    if env:
        roots.append(Path(env))
    roots.append(Path("/Library/Application Support/drlink"))
    if root and str(root) not in ("/", ""):
        base = Path(root)
        roots.append(base / "Library/Application Support/drlink")
    seen: set[str] = set()
    out: list[Path] = []
    for path in roots:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def _is_agent_state_dir(state: Path) -> bool:
    if (state / "client-state.json").is_file():
        return True
    return (state / "frpc.toml").is_file() and (state / "client-identity.key").is_file()


def _agent_state_file_candidates(rel_linux: str, rel_macos: str, root: Optional[str] = None) -> list[Path]:
    """Linux nested paths plus macOS flat Application Support files."""
    base = Path(root) if root else Path("/")
    out: list[Path] = [base / rel_linux]
    for mac in _macos_agent_state_roots(root):
        out.append(mac / rel_macos)
    seen: set[str] = set()
    uniq: list[Path] = []
    for path in out:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(path)
    return uniq


def detect_cli_role(root: Optional[str] = None) -> str:
    """Return 'server', 'agent', or 'unknown'."""
    base = Path(root) if root else Path("/")
    if (base / "etc/drlink/config.json").is_file():
        return "server"
    if (base / "etc/frp/server_token").is_file() and (
        (base / "var/lib/drlink/drlink.db").is_file()
        or (base / "var/lib/drlink/registry.json").is_file()
    ):
        return "server"
    if (base / "etc/frp/client-state.json").is_file():
        return "agent"
    if (base / "etc/frp/frpc.toml").is_file() and (base / "etc/frp/client-identity.key").is_file():
        return "agent"
    for state in _macos_agent_state_roots(root):
        if _is_agent_state_dir(state):
            return "agent"
    return "unknown"


def role_label(role: str) -> str:
    if role == "server":
        return "DRLink Server"
    if role == "agent":
        return "Agent Host"
    return "Unknown"


def load_agent_identity(root: Optional[str] = None) -> dict:
    for path in _agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", root
    ):
        try:
            if not path.is_file():
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        return {
            "machine_id": str(data.get("machine_id") or data.get("id") or "").strip(),
            "hostname": str(data.get("hostname") or data.get("label") or "").strip(),
            "label": str(data.get("label") or data.get("hostname") or "").strip(),
        }
    return {}


def agent_identity_key_path(root: Optional[str] = None) -> Optional[Path]:
    for path in _agent_state_file_candidates(
        "etc/frp/client-identity.key", "client-identity.key", root
    ):
        if path.is_file():
            return path
    return None


def agent_identity_mac_path(root: Optional[str] = None) -> Optional[Path]:
    for path in _agent_state_file_candidates(
        "etc/frp/client-identity.mac", "client-identity.mac", root
    ):
        if path.is_file():
            return path
    return None


def load_agent_server_endpoint(root: Optional[str] = None) -> Optional[tuple[str, int]]:
    """Return configured Agent→Server management endpoint (host, port) or None.

    Local SQLite availability is intentionally not treated as Server reachability.
    """
    base = Path(root) if root else Path("/")
    # Explicit connection info written by enrollment / Apply.
    endpoint_paths = [
        base / "etc/frp/server-endpoint.json",
        base / "var/lib/drlink/server-endpoint.json",
        base / "etc/drlink/server-endpoint.json",
    ]
    endpoint_paths.extend(
        _agent_state_file_candidates("etc/frp/server-endpoint.json", "server-endpoint.json", root)
    )
    for path in endpoint_paths:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = None
            if isinstance(data, dict):
                for key in ("mgmt_url", "management_url", "allocator_url", "url"):
                    url = str(data.get(key) or "").strip()
                    if not url:
                        continue
                    parsed = _parse_host_port_from_url(url)
                    if parsed:
                        return parsed
                host = str(data.get("host") or data.get("server_addr") or data.get("addr") or "").strip()
                port = data.get("port") or data.get("allocator_port") or data.get("mgmt_port") or data.get("server_port")
                if host and port:
                    try:
                        return host, int(port)
                    except (TypeError, ValueError):
                        pass
    # client-state may carry allocator / server URL fragments.
    for state_path in _agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", root
    ):
        if not state_path.is_file():
            continue
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = None
        if isinstance(state, dict):
            # Management/allocator URLs are the authoritative Agent-to-Server
            # management origin. The FRP transport endpoint may intentionally
            # use another port, including tcp/443 in Direct mode.
            for key in (
                "allocator_url",
                "allocator_public_url",
                "mgmt_url",
                "management_url",
                "server_url",
                "enroll_url",
            ):
                url = str(state.get(key) or "").strip()
                if not url:
                    continue
                parsed = _parse_host_port_from_url(url)
                if parsed:
                    return parsed
            host = str(
                state.get("server_addr")
                or state.get("server_host")
                or state.get("frp_server")
                or ""
            ).strip()
            port = (
                state.get("server_port")
                or state.get("allocator_port")
                or state.get("frp_server_port")
            )
            if host and port:
                try:
                    return host, int(port)
                except (TypeError, ValueError):
                    pass
    # frpc.toml / frpc.ini serverAddr + serverPort
    toml_paths = _agent_state_file_candidates("etc/frp/frpc.toml", "frpc.toml", root)
    toml_paths.extend(_agent_state_file_candidates("etc/frp/frpc.ini", "frpc.ini", root))
    for path in toml_paths:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        host = None
        port = None
        for line in text.splitlines():
            raw = line.split("#", 1)[0].strip()
            if not raw or "=" not in raw:
                continue
            key, val = raw.split("=", 1)
            key = key.strip().lower()
            val = val.strip().strip('"').strip("'")
            if key in ("serveraddr", "server_addr"):
                host = val
            elif key in ("serverport", "server_port"):
                try:
                    port = int(val)
                except ValueError:
                    port = None
        if host and port:
            return host, port
    return None


def _parse_host_port_from_url(url: str) -> Optional[tuple[str, int]]:
    text = str(url or "").strip()
    if not text:
        return None
    # Minimal parse without urllib dependency surprises for host:port forms.
    if "://" not in text:
        if ":" in text:
            host, _, port_s = text.rpartition(":")
            try:
                return host.strip("[]"), int(port_s)
            except ValueError:
                return None
        return None
    try:
        from urllib.parse import urlparse

        parsed = urlparse(text)
    except Exception:
        return None
    host = parsed.hostname
    if not host:
        return None
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None
    if port is None:
        return None
    return host, int(port)


# ---------------------------------------------------------------------------
# Access policy mode / enforcement
# ---------------------------------------------------------------------------


def get_access_policy(plane_db, family: str) -> dict:
    plane = _plane_key(family)
    row = plane_db.conn.execute(
        "SELECT * FROM access_policies WHERE plane = ?", (plane,)
    ).fetchone()
    if not row:
        return {"plane": plane, "mode": None, "enforcement": "enabled"}
    return {
        "plane": plane,
        "mode": row["mode"],
        "enforcement": row["enforcement"] or "enabled",
    }


def _plane_key(family: str) -> str:
    text = str(family or "").strip().lower().replace("_", "-")
    if text in ("remote", "remote-access"):
        return "remote"
    if text in ("internet", "internet-access"):
        return "internet"
    if text in ("ai", "ai-access"):
        return "ai"
    raise ControlPlaneError("Unknown access policy family: %s" % family)


# What ``access_policies.enforcement`` says about a plane. An unknown value denies.
#   enabled   the plane is on and its Rules decide
#   disabled  the plane is stopped: DENY ALL on every plane
#   bypassed  the plane is on and its Rules are ignored: ALLOW ALL. Remote Access only; for the others it would
#             be an open proxy or an AI client without limits.
ACCESS_STATES = ("enabled", "disabled", "bypassed")


def enforcement_impact(plane_db, plane: str, state: str, *, mode: Optional[str] = None) -> Optional[dict]:
    """What changing the state of a whole plane does; None when nothing gets more or less access."""
    pol = get_access_policy(plane_db, plane)
    title = _access_family_title(plane)
    current = str(pol["enforcement"] or "enabled").lower()
    rules = _count_blocking_rules(plane_db, plane)
    mode = mode or pol["mode"]
    # A plane that decides by its Rules is taken to allow something, except a WHITELIST without any.
    openness = {"disabled": 0, "bypassed": 2}
    here, there = (openness.get(x, 0 if mode is None or str(mode).lower() == "whitelist" and not rules else 1)
                   for x in (current, state))
    if here == there:
        return None
    rule_only = "To turn off one Rule only, run: set %s-access <RULE> disabled" % plane
    warning = {
        "disabled": "This stops %s: every request is denied (DENY ALL)%s. "
                    "Saved Rules are kept but ignored. %s" % (
                        title, " and its open connections end" if plane == "remote" else "", rule_only),
        "bypassed": "Bypassing the Rules of Remote Access makes every enabled Remote Service reachable from any "
                    "network source that can reach its public endpoint (ALLOW ALL). Saved Rules are kept but "
                    "ignored. To stop access instead, run: set remote-access disabled. %s" % rule_only,
        "enabled": "The saved Rules of %s decide again. %s" % (
            title, "They may allow flows or operations that are denied now." if there > here
            else "Open connections that they do not allow end."),
    }[state]
    return {
        "access_broadened": there > here, "access_narrowed": there < here, "requires_confirmation": True,
        "before": _policy_effective_label(mode, current, rules, plane=plane),
        "after": _policy_effective_label(mode, state, rules, plane=plane),
        "warning": warning,
    }


def first_blacklist_impact() -> dict:
    """Remote Access goes from denying everything to allowing everything that no Rule blocks."""
    return {
        "access_broadened": True, "access_narrowed": False, "requires_confirmation": True,
        "before": "No Policy / DENY ALL", "after": "BLACKLIST / unmatched ALLOW",
        "warning": "A BLACKLIST policy allows every source that no Rule blocks. Remote Access has no policy now and "
                   "denies everything. To allow named sources only, use mode whitelist.",
    }


def set_policy_enforcement(plane_db, family: str, state, *, confirm: Optional[bool] = None) -> dict:
    """Set the state of a whole plane: True/"enabled", False/"disabled" or, for Remote Access, "bypassed"."""
    plane = _plane_key(family)
    state = {True: "enabled", False: "disabled"}.get(state, state)
    if state not in ACCESS_STATES:
        raise ControlPlaneError("Unknown access state: %s" % state)
    pol = get_access_policy(plane_db, plane)
    title = _access_family_title(plane)
    if state == "bypassed" and plane != "remote":
        raise ControlPlaneError(
            "Only Remote Access can bypass its Rules. %s always decides by its Rules, or is stopped.\n\n"
            "No changes were applied." % title)
    if pol["mode"] is None and plane != "remote":
        raise ControlPlaneError(cli_error("No %s policy is configured yet." % title))
    if plane in ("internet", "ai") and str(pol.get("mode") or "").lower() != "whitelist":
        raise ControlPlaneError(
            "%s contains an unsupported policy mode and is fail-closed. "
            "Reset the policy before changing enforcement.\n\nNo changes were applied." % title
        )
    operation = {"enabled": "enable", "disabled": "disable", "bypassed": "bypass"}[state]
    entity = {"type": "%s-access" % plane, "id": plane, "name": plane}
    if str(pol["enforcement"] or "enabled").lower() == state:
        return {"entity": entity, "operation": operation, "revision": plane_db.current_revision(), "no_change": True}

    def write():
        plane_db.conn.execute(
            "UPDATE access_policies SET enforcement = ?, row_version = row_version + 1, updated_at = ? WHERE plane = ?",
            (state, utc_now_iso(), plane),
        )
        return {"entity": entity, "operation": operation}

    return plane_db._mutate(
        "set %s-access %s" % (plane, "enforcement bypass" if state == "bypassed" else state),
        "policy enforcement",
        write,
        confirm=confirm,
        impact=enforcement_impact(plane_db, plane, state),
    )


def access_state_lines(enforcement) -> str:
    """The two facts about a plane, apart from each other: is it on, and do its Rules decide."""
    state = str(enforcement or "enabled").lower()
    if state == "disabled":
        return "Access      : STOPPED (DENY ALL)\nEnforcement : - (no request is evaluated)\n"
    if state == "bypassed":
        return "Access      : ON\nEnforcement : BYPASSED (ALLOW ALL; saved Rules are ignored)\n"
    return "Access      : ON\nEnforcement : %s\n" % state.upper()


def _count_blocking_rules(plane_db, plane: str) -> int:
    """Rules that decide about access now: enabled and not expired."""
    if plane == "ai":
        rows = plane_db.conn.execute("SELECT * FROM ai_policy_rules WHERE enabled = 1")
    else:
        rows = plane_db.conn.execute("SELECT * FROM policy_rules WHERE plane = ? AND enabled = 1", (plane,))
    return sum(map(_rule_expiry_in_effect, rows))


def _access_family_title(plane: str) -> str:
    return {
        "remote": "Remote Access",
        "internet": "Internet Access",
        "ai": "AI Access",
    }[plane]


def _rule_is_enabled(plane_db, plane: str, name: str) -> bool:
    if plane == "ai":
        row = plane_db.conn.execute(
            "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
            (name,),
        ).fetchone()
    else:
        row = plane_db._get_rule(plane, name)
    return bool(row and row["enabled"] and _rule_expiry_in_effect(row))


def blacklist_rule_impact(
    plane_db,
    family: str,
    rule_name: str,
    *,
    disabling: bool = False,
) -> Optional[dict]:
    """Return access-broadening impact when this removes a BLACKLIST block.

    Applies to delete or disable of an enabled BLACKLIST rule while enforcement
    is enabled: what the rule blocked is allowed afterwards, whether or not
    other rules stay. Matches the policy disable/reset confirmation model.
    """
    plane = _plane_key(family)
    pol = get_access_policy(plane_db, plane)
    if str(pol.get("mode") or "").lower() != "blacklist":
        return None
    if str(pol.get("enforcement") or "enabled").lower() != "enabled":
        return None
    if not _rule_is_enabled(plane_db, plane, rule_name):
        return None
    enabled = _count_blocking_rules(plane_db, plane)
    title = _access_family_title(plane)
    action = "disabling" if disabling else "removing"
    if enabled > 1:
        return {
            "access_broadened": True,
            "access_narrowed": False,
            "warning": "This change broadens %s by %s a BLACKLIST blocking Rule." % (title, action),
            "affected_rules": [rule_name],
            "before": "BLACKLIST / Enforcement ENABLED / Effective blocking rules: %d" % enabled,
            "after": "BLACKLIST / Effective blocking rules: %d / what only '%s' blocked: ALLOW"
            % (enabled - 1, rule_name),
        }
    return {
        "access_broadened": True,
        "access_narrowed": False,
        "warning": "This change broadens %s by %s the last BLACKLIST blocking Rule."
        % (title, action),
        "affected_rules": [rule_name],
        "before": "BLACKLIST / Enforcement ENABLED / Effective blocking rules: 1",
        "after": "BLACKLIST / last blocking Rule %s / Effective result: ALLOW"
        % ("disabled" if disabling else "removed"),
    }


def whitelist_last_rule_impact(
    plane_db,
    family: str,
    rule_name: str,
    *,
    disabling: bool = False,
) -> Optional[dict]:
    """Return outage/narrowing impact when this clears the last WHITELIST allow.

    Applies to delete or disable of the final enabled WHITELIST rule while
    enforcement is enabled. Effective result becomes DENY ALL; this is not
    access broadening and must not be labeled as such.
    """
    plane = _plane_key(family)
    pol = get_access_policy(plane_db, plane)
    if str(pol.get("mode") or "").lower() != "whitelist":
        return None
    if str(pol.get("enforcement") or "enabled").lower() != "enabled":
        return None
    if not _rule_is_enabled(plane_db, plane, rule_name):
        return None
    enabled = _count_blocking_rules(plane_db, plane)
    if enabled != 1:
        return None
    title = _access_family_title(plane)
    action = "disabling" if disabling else "removing"
    return {
        "access_broadened": False,
        "access_narrowed": True,
        "requires_confirmation": True,
        "warning": (
            "This change narrows %s by %s the last enabled WHITELIST Rule; "
            "effective result becomes DENY ALL."
        )
        % (title, action),
        "affected_rules": [rule_name],
        "before": "WHITELIST / Enforcement ENABLED / Effective enabled rules: 1",
        "after": "WHITELIST / last enabled Rule %s / Effective result: DENY ALL"
        % ("disabled" if disabling else "removed"),
    }


def last_enabled_rule_mutation_impact(
    plane_db,
    family: str,
    rule_name: str,
    *,
    disabling: bool = False,
) -> Optional[dict]:
    """BLACKLIST broadening or WHITELIST DENY ALL outage impact for rule mutation."""
    return blacklist_rule_impact(
        plane_db, family, rule_name, disabling=disabling
    ) or whitelist_last_rule_impact(
        plane_db, family, rule_name, disabling=disabling
    )


def _rule_service_public_name(plane_db, rule_id: str) -> Optional[str]:
    ref = plane_db.conn.execute(
        "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ?",
        (rule_id,),
    ).fetchone()
    if not ref:
        return None
    if ref["ref_kind"] == "service_object":
        row = plane_db.conn.execute(
            "SELECT name FROM service_objects WHERE id = ?", (ref["ref_id"],)
        ).fetchone()
        return row["name"] if row else None
    if ref["ref_kind"] == "service_group":
        row = plane_db.conn.execute(
            "SELECT name FROM service_groups WHERE id = ?", (ref["ref_id"],)
        ).fetchone()
        return row["name"] if row else None
    return None


def _selector_token_changed(current: Optional[str], desired: Optional[str]) -> bool:
    if desired is None:
        return False
    return str(current or "").strip().lower() != str(desired).strip().lower()


def _paths_changed(current: list[str], desired: Optional[list[str]]) -> bool:
    if desired is None:
        return False
    return {str(p).strip() for p in (current or [])} != {str(p).strip() for p in desired}


def _combined_impact(impacts) -> Optional[dict]:
    """One question that shows every effect of one command."""
    found = [impact for impact in impacts if impact]
    if len(found) < 2:
        return found[0] if found else None

    def any_of(key):
        values = [impact.get(key, False) for impact in found]
        return True if any(values) else None if None in values else False

    def together(key, between):
        return between.join(dict.fromkeys(str(impact[key]) for impact in found if impact.get(key)))
    return {
        "access_broadened": any_of("access_broadened"),
        "access_narrowed": any_of("access_narrowed"),
        "requires_confirmation": True,
        "warning": together("warning", "\n"),
        "affected_rules": list(dict.fromkeys(name for impact in found for name in impact.get("affected_rules") or ())),
        "before": together("before", "\n  "),
        "after": together("after", "\n  "),
    }


def _expiry_extension_impact(existing, expires: Optional[str], title: str, enabled: Optional[bool]) -> Optional[dict]:
    """A Rule that ended or will end allows for longer: the same decision as a new one."""
    import drlink_rule_expiry

    if expires is None or not (bool(existing["enabled"]) if enabled is None else enabled):
        return None
    current = drlink_rule_expiry.row_expires_at(existing)
    if not current:
        return None
    try:
        desired = drlink_rule_expiry.parse_expires(expires)
    except ValueError:
        return None  # the write refuses it with the reason
    over = drlink_rule_expiry.row_is_expired(existing)
    if desired == current or (desired is not None and desired < current and not over):
        return None  # nothing is prolonged; the write refuses an instant that already passed
    return {
        "access_broadened": True,
        "access_narrowed": False,
        "requires_confirmation": True,
        "warning": "This change broadens %s by %s Rule '%s'."
        % (title, "bringing back the expired" if over else "extending the time of", existing["name"]),
        "affected_rules": [existing["name"]],
        "before": "Rule %s %s" % ("expired at" if over else "expires at", current),
        "after": "Rule expires at %s" % desired if desired else "Rule never expires",
    }


def access_rule_update_security_impact(
    plane_db,
    family: str,
    rule_name: str,
    *,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    service: Optional[str] = None,
    enabled: Optional[bool] = None,
    expires: Optional[str] = None,
) -> Optional[dict]:
    """Security impact for Remote/Internet Rule mutation (enable / selector change).

    Covers DENY→ALLOW broadening from enabling a WHITELIST Rule or changing
    selectors on an enabled BLACKLIST Rule. Disable/delete last-rule cases remain
    in last_enabled_rule_mutation_impact().
    """
    plane = _plane_key(family)
    if plane == "ai":
        return None
    existing = plane_db._get_rule(plane, rule_name)
    if existing is None:
        return None
    pol = get_access_policy(plane_db, plane)
    mode = str(pol.get("mode") or "").lower()
    if str(pol.get("enforcement") or "enabled").lower() != "enabled":
        return None
    title = _access_family_title(plane)
    was_enabled = bool(existing["enabled"])
    will_enable = (enabled is True) and not was_enabled
    will_disable = (enabled is False) and was_enabled
    if will_disable:
        return None

    view = plane_db._rule_view(existing)
    cur_src = (view.get("sources") or [None])[0]
    cur_dst = (view.get("destinations") or [None])[0]
    cur_svc = _rule_service_public_name(plane_db, existing["id"])
    selector_changed = any(
        (
            _selector_token_changed(cur_src, source),
            _selector_token_changed(cur_dst, destination),
            _selector_token_changed(cur_svc, service),
        )
    )
    effectively_enabled = was_enabled if enabled is None else bool(enabled)

    effects = []
    if mode == "whitelist" and will_enable:
        effects.append({
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": (
                "This change broadens %s by enabling WHITELIST Rule '%s'."
                % (title, rule_name)
            ),
            "affected_rules": [rule_name],
            "before": "WHITELIST / Rule disabled / matching flows DENY",
            "after": "WHITELIST / Rule enabled / matching flows ALLOW",
        })
    if mode == "whitelist":
        effects.append(_expiry_extension_impact(existing, expires, title, enabled))

    if mode == "blacklist" and effectively_enabled and selector_changed:
        return {
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": (
                "This change may broaden %s by changing selectors on enabled "
                "BLACKLIST Rule '%s'." % (title, rule_name)
            ),
            "affected_rules": [rule_name],
            "before": "BLACKLIST / enabled Rule selectors block matching flows",
            "after": (
                "BLACKLIST / changed selectors / previously blocked flows may ALLOW"
            ),
        }

    if mode == "whitelist" and effectively_enabled and selector_changed:
        # A subset of the same leaf references cannot add matches, even when
        # leaves overlap. Preserve the established non-broadening fast path.
        # Different leaf names, however, do not prove different traffic domains.
        non_broadening = True
        non_narrowing = True
        try:
            for field, current, desired in (
                ("source", cur_src, source),
                ("destination", cur_dst, destination),
                ("service", cur_svc, service),
            ):
                if not _selector_token_changed(current, desired):
                    continue
                if field == "service":
                    _, before = _service_test_leaves(plane_db, str(current))
                    _, after = _service_test_leaves(plane_db, str(desired))
                else:
                    _, before = _network_test_leaves(plane_db, str(current), role=field)
                    _, after = _network_test_leaves(plane_db, str(desired), role=field)
                before = {name.lower() for name in before}
                after = {name.lower() for name in after}
                non_broadening = non_broadening and after.issubset(before)
                non_narrowing = non_narrowing and before.issubset(after)
        except ControlPlaneError:
            non_broadening = non_narrowing = False
        if non_broadening:
            return _combined_impact(effects)
        effects.append({
            "access_broadened": None,
            "access_narrowed": False if non_narrowing else None,
            "traffic_direction_unknown": True,
            "requires_confirmation": True,
            "warning": (
                "Selector membership changes on enabled WHITELIST %s Rule '%s'. "
                "%s Review the selectors before applying."
                % (title, rule_name,
                   "Traffic direction: UNKNOWN; permitted traffic may broaden or remain equivalent."
                   if non_narrowing else
                   "Traffic direction: UNKNOWN; permitted traffic may broaden, narrow, or remain equivalent.")
            ),
            "affected_rules": [rule_name],
            "before": "Selectors: source=%s; destination=%s; service=%s"
            % (cur_src, cur_dst, cur_svc),
            "after": "Selectors: source=%s; destination=%s; service=%s"
            % (source if source is not None else cur_src,
               destination if destination is not None else cur_dst,
               service if service is not None else cur_svc),
        })

    return _combined_impact(effects)


def ai_access_rule_update_security_impact(
    plane_db,
    rule_name: str,
    *,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    permission: Optional[str] = None,
    paths: Optional[list[str]] = None,
    enabled: Optional[bool] = None,
    expires: Optional[str] = None,
) -> Optional[dict]:
    """Security impact for AI Access Rule mutation (enable / selector change)."""
    existing = plane_db.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rule_name,)
    ).fetchone()
    if existing is None:
        return None
    pol = get_access_policy(plane_db, "ai")
    mode = str(pol.get("mode") or "").lower()
    if str(pol.get("enforcement") or "enabled").lower() != "enabled":
        return None
    title = _access_family_title("ai")
    was_enabled = bool(existing["enabled"])
    will_enable = (enabled is True) and not was_enabled
    will_disable = (enabled is False) and was_enabled
    if will_disable:
        return None

    # Local import-safe view (mirrors bundle helper fields).
    principal = None
    if existing["source_identity_id"]:
        principal = plane_db.conn.execute(
            "SELECT name FROM ai_principals WHERE id = ?",
            (existing["source_identity_id"],),
        ).fetchone()
    cur_src = principal["name"] if principal else None
    cur_dst = None
    dkind = existing["destination_ref_kind"]
    if dkind == "object":
        row = plane_db.conn.execute(
            "SELECT name FROM objects WHERE id = ?", (existing["destination_ref_id"],)
        ).fetchone()
        cur_dst = row["name"] if row else None
    elif dkind == "group":
        row = plane_db.conn.execute(
            "SELECT name FROM object_groups WHERE id = ?",
            (existing["destination_ref_id"],),
        ).fetchone()
        cur_dst = row["name"] if row else None
    elif dkind == "server" and existing["destination_ref_id"] == SERVER_SELF_REF_ID:
        cur_dst = SERVER_SELF_TARGET
    elif dkind == TRUSTED_MANAGED_HOSTS_KIND and existing["destination_ref_id"] == TRUSTED_MANAGED_HOSTS_REF_ID:
        cur_dst = TRUSTED_MANAGED_HOSTS_TARGET
    elif dkind == MANAGED_HOST_GROUP_KIND:
        cur_dst = MANAGED_HOST_GROUP_PREFIX + str(existing["destination_ref_id"])
    cur_perm = None
    pkind = existing["permission_ref_kind"]
    if pkind == "permission_object":
        row = plane_db.conn.execute(
            "SELECT name FROM permission_objects WHERE id = ?",
            (existing["permission_ref_id"],),
        ).fetchone()
        cur_perm = row["name"] if row else None
    elif pkind == "permission_group":
        row = plane_db.conn.execute(
            "SELECT name FROM permission_groups WHERE id = ?",
            (existing["permission_ref_id"],),
        ).fetchone()
        cur_perm = row["name"] if row else None
    cur_paths = list_ai_policy_path_scopes(plane_db, existing["name"])

    selector_changed = any(
        (
            _selector_token_changed(cur_src, source),
            _selector_token_changed(cur_dst, destination),
            _selector_token_changed(cur_perm, permission),
            _paths_changed(cur_paths, paths),
        )
    )
    effectively_enabled = was_enabled if enabled is None else bool(enabled)

    effects = []
    if mode == "whitelist" and will_enable:
        effects.append({
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": (
                "This change broadens %s by enabling WHITELIST Rule '%s'."
                % (title, rule_name)
            ),
            "affected_rules": [rule_name],
            "before": "WHITELIST / Rule disabled / matching operations DENY",
            "after": "WHITELIST / Rule enabled / matching operations ALLOW",
        })
    if mode == "whitelist":
        effects.append(_expiry_extension_impact(existing, expires, title, enabled))

    if mode == "blacklist" and effectively_enabled and selector_changed:
        return {
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": (
                "This change may broaden %s by changing selectors on enabled "
                "BLACKLIST Rule '%s'." % (title, rule_name)
            ),
            "affected_rules": [rule_name],
            "before": "BLACKLIST / enabled Rule selectors block matching operations",
            "after": (
                "BLACKLIST / changed selectors / previously denied operations may ALLOW"
            ),
        }

    if mode == "whitelist" and effectively_enabled and selector_changed:
        changes = [(label, now, new) for label, now, new, changed in (
            ("source", cur_src, source, _selector_token_changed(cur_src, source)),
            ("destination", cur_dst, destination, _selector_token_changed(cur_dst, destination)),
            ("permission", cur_perm, permission, _selector_token_changed(cur_perm, permission)),
            ("paths", ",".join(cur_paths) or "none", ",".join(paths or ()) or "none", _paths_changed(cur_paths, paths)),
        ) if changed]
        effects.append({
            "access_broadened": True,
            "access_narrowed": False,
            "requires_confirmation": True,
            "warning": (
                "This change may broaden %s by changing selectors on enabled "
                "WHITELIST Rule '%s'." % (title, rule_name)
            ),
            "affected_rules": [rule_name],
            "before": "WHITELIST / enabled Rule match set: "
                      + "; ".join("%s=%s" % (label, now) for label, now, _new in changes),
            "after": "WHITELIST / changed selectors / additional operations may ALLOW: "
                     + "; ".join("%s=%s" % (label, new) for label, _now, new in changes),
        })
    return _combined_impact(effects)


def _policy_restrictiveness_rank(
    mode: Optional[str], enforcement: str, *, plane: str, enabled_rules: int
) -> int:
    """Higher rank = more restrictive effective posture for restore impact."""
    plane_n = _plane_key(plane)
    mode_l = str(mode or "").strip().lower() or None
    enf = str(enforcement or "enabled").strip().lower()
    if plane_n in ("internet", "ai"):
        # Restricted planes fail closed unless an enabled WHITELIST has at
        # least one enabled Rule that can authorize a subset of traffic/tools.
        if enf != "enabled" or mode_l != "whitelist" or enabled_rules <= 0:
            return 3  # DENY ALL
        return 2      # selective ALLOW
    if enf == "bypassed":
        return 0      # ALLOW ALL
    if enf != "enabled" or mode_l is None:
        return 3      # DENY ALL
    if mode_l == "blacklist":
        return 1
    if mode_l == "whitelist":
        return 2
    return 3          # invalid state fails closed


def _policy_effective_label(
    mode: Optional[str], enforcement: str, enabled_rules: int, *, plane: str
) -> str:
    plane_n = _plane_key(plane)
    mode_l = str(mode or "").strip().lower() or None
    enf = str(enforcement or "enabled").strip().lower()
    if plane_n in ("internet", "ai"):
        if mode_l is None:
            return "No Policy / DENY ALL"
        mode_u = str(mode).upper()
        if enf != "enabled":
            return "%s / Access STOPPED / DENY ALL" % mode_u
        if mode_l != "whitelist":
            return "%s / unsupported mode / DENY ALL" % mode_u
        if enabled_rules <= 0:
            return "WHITELIST / Enforcement ENABLED / 0 enabled Rules / DENY ALL"
        return "WHITELIST / Enforcement ENABLED / %s enabled Rule(s) / unmatched DENY" % enabled_rules
    mode_u = str(mode).upper() if mode_l else "No Policy"
    if enf == "disabled":
        return "%s / Access STOPPED / DENY ALL" % mode_u
    if enf == "bypassed":
        return "%s / Enforcement BYPASSED / ALLOW ALL" % mode_u
    if mode_l is None:
        return "No Policy / DENY ALL"
    if mode_l not in ("blacklist", "whitelist"):
        return "%s / invalid mode / DENY ALL" % mode_u
    unmatched = "DENY" if mode_l == "whitelist" else "ALLOW"
    return "%s / Enforcement ENABLED / %s enabled Rule(s) / unmatched %s" % (
        mode_u, enabled_rules, unmatched
    )


def _unresolvable_semantic(kind: str, ref_id: str, reason: str = "missing") -> str:
    """Fail-closed marker when referenced semantics cannot be expanded."""
    return "UNRESOLVABLE:%s:%s:%s" % (kind or "?", ref_id or "?", reason)


def _object_value_semantics(conn: sqlite3.Connection, object_id: str) -> list[str]:
    """Canonical leaf semantics for one Network Object (type + normalized values)."""
    obj = conn.execute(
        "SELECT id, type FROM objects WHERE id = ?", (object_id,)
    ).fetchone()
    if obj is None:
        return [_unresolvable_semantic("object", object_id)]
    otype = str(obj["type"] or "").strip().lower() or "?"
    if otype == "managed_endpoint":
        addrs = [
            str(r["address"])
            for r in conn.execute(
                "SELECT address FROM endpoint_addresses "
                "WHERE endpoint_object_id = ? ORDER BY address COLLATE NOCASE",
                (object_id,),
            )
        ]
        if not addrs:
            ep = conn.execute(
                "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                (object_id,),
            ).fetchone()
            client = str(ep["client_id"]) if ep and ep["client_id"] else "-"
            return ["managed_endpoint:client=%s" % client]
        return ["managed_endpoint:%s" % a for a in addrs]
    vals = [
        str(r["normalized"] if r["normalized"] is not None else r["value"])
        for r in conn.execute(
            "SELECT value, normalized FROM object_values "
            "WHERE object_id = ? ORDER BY COALESCE(normalized, value) COLLATE NOCASE",
            (object_id,),
        )
    ]
    if not vals:
        return ["%s:<empty>" % otype]
    return ["%s:%s" % (otype, v) for v in vals]


def _expand_network_group_semantics(
    conn: sqlite3.Connection, group_id: str, seen: Optional[set] = None
) -> list[str]:
    seen = set() if seen is None else seen
    if group_id in seen:
        return [_unresolvable_semantic("group", group_id, "cycle")]
    seen.add(group_id)
    grp = conn.execute(
        "SELECT id FROM object_groups WHERE id = ?", (group_id,)
    ).fetchone()
    if grp is None:
        return [_unresolvable_semantic("group", group_id)]
    out: list[str] = []
    for mem in conn.execute(
        "SELECT member_kind, member_id FROM object_group_members "
        "WHERE group_id = ? ORDER BY member_kind, member_id",
        (group_id,),
    ):
        kind = str(mem["member_kind"] or "").lower()
        mid = mem["member_id"]
        if kind == "object":
            out.extend(_object_value_semantics(conn, mid))
        elif kind == "group":
            out.extend(_expand_network_group_semantics(conn, mid, seen))
        else:
            out.append(_unresolvable_semantic(kind or "member", mid, "unknown-kind"))
    return sorted(set(out), key=lambda s: s.lower())


def _state_root(conn: sqlite3.Connection) -> Optional[Path]:
    """The root directory that this control database belongs to; None for one that is elsewhere."""
    from drlink_control_db import DEFAULT_DB_REL

    path = next((row[2] for row in conn.execute("PRAGMA database_list") if row[1] == "main"), "") or ""
    return Path(path[:-len(DEFAULT_DB_REL)] or "/") if path.endswith("/" + DEFAULT_DB_REL) else None


def _registry_state(root) -> dict:
    """The registry of a Server or of an extracted backup; {} when there is none that can be read."""
    from drlink_upgrade_reconcile import MgmtIdentityError, load_forensic_client_inventory
    from frp_client_registry import load_server_registry

    try:
        return load_server_registry(root)[2]
    except (OSError, ValueError, TypeError, KeyError):
        try:    # the configuration in a backup may name a path of the Server that it was made on
            return load_forensic_client_inventory(Path(root)) or {}
        except MgmtIdentityError:
            return {}


def _trusted_hosts(conn: sqlite3.Connection) -> dict:
    """Host ID -> name of every Managed Host that rules can mean and that may connect."""
    return {row["id"]: row["name"] or row["id"] for row in conn.execute(
        "SELECT id, COALESCE(NULLIF(label,''), hostname) AS name FROM clients "
        "WHERE COALESCE(trust_status,'trusted')='trusted' AND lower(COALESCE(status,'')) NOT IN ('retired','removed','deleted')")}


def _semantic_network_ref(conn: sqlite3.Connection, kind: str, ref_id: str, root=None) -> str:
    kind_l = str(kind or "").lower()
    if kind_l == TRUSTED_MANAGED_HOSTS_KIND:
        if ref_id != TRUSTED_MANAGED_HOSTS_REF_ID:
            return _unresolvable_semantic(kind_l, ref_id)
        return "%s{%s}" % (TRUSTED_MANAGED_HOSTS_TARGET, ",".join(sorted(_trusted_hosts(conn))))
    if kind_l == MANAGED_HOST_GROUP_KIND:
        # The registry owns the members, as for the decision itself (_managed_host_group_matches).
        root = root if root is not None else _state_root(conn)
        inventory = _valid_group_inventory(_registry_state(root)) if root is not None else {}
        if not inventory:
            return _unresolvable_semantic(kind_l, ref_id, "no-registry")
        members = [cid for cid in _trusted_hosts(conn)
                   if ref_id in (inventory.get("groups") or {}) and ref_id in (inventory["clients"].get(cid, {}).get("group_ids") or [])]
        return "%s%s{%s}" % (MANAGED_HOST_GROUP_PREFIX, ref_id, ",".join(sorted(members)))
    if kind_l == "server":
        return SERVER_SELF_TARGET if ref_id == SERVER_SELF_REF_ID else _unresolvable_semantic(kind_l, ref_id)
    if kind_l == "object":
        leaves = _object_value_semantics(conn, ref_id)
        return "{%s}" % ",".join(leaves)
    if kind_l == "group":
        leaves = _expand_network_group_semantics(conn, ref_id, set())
        return "{%s}" % ",".join(leaves)
    return _unresolvable_semantic(kind_l, ref_id, "unknown-kind")


def _service_object_semantics(conn: sqlite3.Connection, object_id: str) -> list[str]:
    sobj = conn.execute(
        "SELECT type, port FROM service_objects WHERE id = ?", (object_id,)
    ).fetchone()
    if sobj is None:
        return [_unresolvable_semantic("service_object", object_id)]
    return ["%s:%s" % (str(sobj["type"]).lower(), int(sobj["port"]))]


def _expand_service_group_semantics(conn: sqlite3.Connection, group_id: str) -> list[str]:
    grp = conn.execute(
        "SELECT id FROM service_groups WHERE id = ?", (group_id,)
    ).fetchone()
    if grp is None:
        return [_unresolvable_semantic("service_group", group_id)]
    out: list[str] = []
    for member in conn.execute(
        "SELECT s.id AS id FROM service_group_members m "
        "JOIN service_objects s ON s.id = m.service_object_id "
        "WHERE m.group_id = ? ORDER BY s.name COLLATE NOCASE",
        (group_id,),
    ):
        out.extend(_service_object_semantics(conn, member["id"]))
    return sorted(set(out), key=lambda s: s.lower())


def _semantic_service_ref(conn: sqlite3.Connection, kind: str, ref_id: str) -> str:
    kind_l = str(kind or "").lower()
    if kind_l == "service_object":
        return "{%s}" % ",".join(_service_object_semantics(conn, ref_id))
    if kind_l == "service_group":
        return "{%s}" % ",".join(_expand_service_group_semantics(conn, ref_id))
    return _unresolvable_semantic(kind_l, ref_id, "unknown-kind")


def _permission_object_semantics(conn: sqlite3.Connection, object_id: str) -> list[str]:
    obj = conn.execute(
        "SELECT id FROM permission_objects WHERE id = ?", (object_id,)
    ).fetchone()
    if obj is None:
        return [_unresolvable_semantic("permission_object", object_id)]
    perms = [
        str(r["permission"]).lower()
        for r in conn.execute(
            "SELECT permission FROM permission_object_members "
            "WHERE permission_object_id = ? ORDER BY permission COLLATE NOCASE",
            (object_id,),
        )
    ]
    if not perms:
        return ["permission:<empty>"]
    return perms


def _expand_permission_group_semantics(conn: sqlite3.Connection, group_id: str) -> list[str]:
    grp = conn.execute(
        "SELECT id FROM permission_groups WHERE id = ?", (group_id,)
    ).fetchone()
    if grp is None:
        return [_unresolvable_semantic("permission_group", group_id)]
    out: list[str] = []
    for member in conn.execute(
        "SELECT permission_object_id FROM permission_group_members "
        "WHERE group_id = ? ORDER BY permission_object_id",
        (group_id,),
    ):
        out.extend(_permission_object_semantics(conn, member["permission_object_id"]))
    return sorted(set(out), key=lambda s: s.lower())


def _semantic_permission_ref(conn: sqlite3.Connection, kind: str, ref_id: str) -> str:
    kind_l = str(kind or "").lower()
    if kind_l == "permission_object":
        return "{%s}" % ",".join(_permission_object_semantics(conn, ref_id))
    if kind_l == "permission_group":
        return "{%s}" % ",".join(_expand_permission_group_semantics(conn, ref_id))
    return _unresolvable_semantic(kind_l, ref_id, "unknown-kind")


_EXPIRED_MARK = " (over)"


def _rule_time_semantics(row) -> str:
    """How long a rule stands: a restored rule without its later expiry opens what has ended."""
    expires = row["expires_at"] if "expires_at" in row.keys() else None
    if not expires:
        return ""
    return "|expires=%s%s" % (expires, "" if _rule_expiry_in_effect(row) else _EXPIRED_MARK)


def _enabled_rule_fingerprints(conn: sqlite3.Connection, plane: str, root=None) -> set[str]:
    """Effective-semantics fingerprints of enabled Rules for restore comparison.

    Public reference names alone are insufficient: same-name Object/Group/Service
    mutations change effective match sets and must not evade confirmation.
    Unresolvable refs fingerprint as UNRESOLVABLE markers (fail closed).
    """
    out: set[str] = set()
    if plane == "ai":
        rows = conn.execute(
            "SELECT * FROM ai_policy_rules WHERE enabled = 1 ORDER BY name COLLATE NOCASE"
        ).fetchall()
        for row in rows:
            src = "-"
            if row["source_identity_id"]:
                principal = conn.execute(
                    "SELECT name FROM ai_principals WHERE id = ?",
                    (row["source_identity_id"],),
                ).fetchone()
                src = str(principal["name"] if principal else row["source_identity_id"])
            dst = "-"
            if row["destination_ref_kind"] and row["destination_ref_id"]:
                dst = _semantic_network_ref(
                    conn, row["destination_ref_kind"], row["destination_ref_id"], root
                )
            perm = "-"
            if row["permission_ref_kind"] and row["permission_ref_id"]:
                perm = _semantic_permission_ref(
                    conn, row["permission_ref_kind"], row["permission_ref_id"]
                )
            paths = []
            try:
                for prow in conn.execute(
                    "SELECT pattern FROM ai_policy_path_scopes WHERE rule_id = ? "
                    "ORDER BY pattern COLLATE NOCASE",
                    (row["id"],),
                ):
                    paths.append(str(prow["pattern"]))
            except sqlite3.Error:
                paths = []
            fingerprint = "ai|%s|src=%s|dst=%s|perm=%s|paths=%s" % (
                row["name"], src, dst, perm, ",".join(paths) or "-")
            if "execution_json" in row.keys() and row["execution_json"] is not None:
                fingerprint += "|execution=" + str(row["execution_json"])
            if "job_timeout_seconds" in row.keys() and row["job_timeout_seconds"] is not None:
                fingerprint += "|job_timeout=" + str(row["job_timeout_seconds"])
            out.add(fingerprint + _rule_time_semantics(row))
        return out

    rows = conn.execute(
        "SELECT * FROM policy_rules WHERE plane = ? AND enabled = 1 "
        "ORDER BY name COLLATE NOCASE",
        (plane,),
    ).fetchall()
    for row in rows:
        sources = []
        for s in conn.execute(
            "SELECT ref_kind, ref_id FROM rule_sources WHERE rule_id = ? "
            "ORDER BY ref_kind, ref_id",
            (row["id"],),
        ):
            sources.append(_semantic_network_ref(conn, s["ref_kind"], s["ref_id"]))
        destinations = []
        for s in conn.execute(
            "SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id = ? "
            "ORDER BY ref_kind, ref_id",
            (row["id"],),
        ):
            destinations.append(_semantic_network_ref(conn, s["ref_kind"], s["ref_id"]))
        services = []
        refs = list(
            conn.execute(
                "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ? "
                "ORDER BY ref_kind, ref_id",
                (row["id"],),
            )
        )
        for s in refs:
            services.append(_semantic_service_ref(conn, s["ref_kind"], s["ref_id"]))
        if not services:
            for s in conn.execute(
                "SELECT protocol, port FROM rule_services "
                "WHERE rule_id = ? ORDER BY protocol, port",
                (row["id"],),
            ):
                services.append("{%s:%s}" % (s["protocol"], s["port"]))
        out.add(
            "%s|%s|src=%s|dst=%s|svc=%s"
            % (
                plane,
                row["name"],
                ",".join(sources) or "-",
                ",".join(destinations) or "-",
                ",".join(services) or "-",
            )
            + _rule_time_semantics(row)
        )
    return out


def _access_policy_snapshot(conn: sqlite3.Connection, plane: str, root=None) -> dict:
    row = conn.execute(
        "SELECT mode, enforcement FROM access_policies WHERE plane = ?", (plane,)
    ).fetchone()
    mode = None
    enforcement = "enabled"
    if row is not None:
        mode = row["mode"]
        enforcement = row["enforcement"] or "enabled"
    rules = _enabled_rule_fingerprints(conn, plane, root)
    in_effect = sum(not rule.endswith(_EXPIRED_MARK) for rule in rules)
    return {
        "plane": plane,
        "mode": mode,
        "enforcement": enforcement,
        "rank": _policy_restrictiveness_rank(
            mode, enforcement, plane=plane, enabled_rules=in_effect
        ),
        "rules": rules,
        "in_effect": in_effect,
        "label": _policy_effective_label(
            mode, enforcement, in_effect, plane=plane
        ),
    }


def _returning_hosts(live_conn: sqlite3.Connection, candidate_conn: sqlite3.Connection) -> list[str]:
    """Hosts that the backup trusts and that are gone, revoked, retired or removed now."""
    try:
        live = _trusted_hosts(live_conn)
    except sqlite3.OperationalError:
        live = {}       # the present state cannot be read: nothing says that a host may come back
    return sorted((name for cid, name in _trusted_hosts(candidate_conn).items() if cid not in live), key=str.casefold)


def _usable_enrollments(root) -> dict:
    """Enrollment codes, plain and Zero-Touch, that a host can still enroll with."""
    import time

    found = {}
    if root is None:
        return found
    for path in sorted((Path(root) / "var/lib/drlink/enrollments").glob("*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            if not record.get("revoked_at") and not record.get("used_at") and int(record.get("expires_at") or 0) > time.time():
                found[path.stem] = {"id": path.stem, "label": str(record.get("label") or record.get("note") or ""),
                                    "expires_at": int(record["expires_at"])}
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            # The allocator refuses such a file too, so nobody can enroll with it.
            _LOG.warning("Enrollment %s cannot be read and is left out: %s", path.stem, type(exc).__name__)
    return found


def restore_access_security_impact(
    live_conn: sqlite3.Connection,
    candidate_conn: sqlite3.Connection,
    *,
    live_root=None,
    candidate_root=None,
) -> Optional[dict]:
    """Security impact for Server DR restore across Remote / Internet / AI Access.

    Also the hosts and enrollment codes that were given up since the backup and that it would
    make valid again. Each side's files are found beside its database, or below its ``root``.

    Requires confirmation when restore broadens access (including restrictive
    policy → No Policy / enforcement disabled) or when it causes DENY ALL
    outage-safety narrowing, matching Apply conventions.
    """
    broadened_families: list[str] = []
    narrowed_families: list[str] = []
    before_lines: list[str] = []
    after_lines: list[str] = []

    for plane in POLICY_PLANES:
        title = _access_family_title(plane)
        live = _access_policy_snapshot(live_conn, plane, live_root)
        cand = _access_policy_snapshot(candidate_conn, plane, candidate_root)
        before_lines.append("%s: %s" % (title, live["label"]))
        after_lines.append("%s: %s" % (title, cand["label"]))

        live_rules: set[str] = live["rules"]
        cand_rules: set[str] = cand["rules"]
        family_broaden = False
        family_narrow = False

        if cand["rank"] < live["rank"]:
            family_broaden = True
        elif cand["rank"] > live["rank"]:
            family_narrow = True
        elif live["rank"] == cand["rank"] and live["rank"] in (0, 3):
            # Both equivalent all-open (Remote) or all-deny (restricted/invalid) postures.
            pass
        elif live["mode"] == "blacklist" and cand["mode"] == "blacklist":
            # Fewer / weaker blocks broaden; added blocks narrow.
            if not live_rules.issubset(cand_rules):
                family_broaden = True
            if not cand_rules.issubset(live_rules):
                family_narrow = True
        elif live["mode"] == "whitelist" and cand["mode"] == "whitelist":
            # Expanded allow set broadens; shrunk allow set narrows (DENY ALL risk).
            if not cand_rules.issubset(live_rules):
                family_broaden = True
            if not live_rules.issubset(cand_rules):
                family_narrow = True
        elif live_rules != cand_rules or live["mode"] != cand["mode"]:
            # Fail closed on ambiguous mode/rule transitions.
            family_broaden = True
            family_narrow = True

        # WHITELIST with zero enabled rules is DENY ALL outage.
        if (
            cand["mode"] == "whitelist"
            and str(cand["enforcement"]).lower() == "enabled"
            and not cand["in_effect"]
            and (
                live["mode"] != "whitelist"
                or live["in_effect"]
                or str(live["enforcement"]).lower() != "enabled"
            )
        ):
            family_narrow = True

        if family_broaden:
            broadened_families.append(title)
        if family_narrow:
            narrowed_families.append(title)

    hosts = _returning_hosts(live_conn, candidate_conn)
    usable_now = _usable_enrollments(live_root if live_root is not None else _state_root(live_conn))
    enrollments = [item for key, item in _usable_enrollments(
        candidate_root if candidate_root is not None else _state_root(candidate_conn)).items() if key not in usable_now]
    if not broadened_families and not narrowed_families and not hosts and not enrollments:
        return None

    warning_bits = []
    if hosts:
        warning_bits.append("This restore trusts %d Managed Host(s) again that were removed or revoked since the backup: %s%s."
                            % (len(hosts), ", ".join(hosts[:10]), ", ..." if len(hosts) > 10 else ""))
        before_lines.append("Managed Hosts: %d of the backup removed or revoked" % len(hosts))
        after_lines.append("Managed Hosts: trusted again, with their Remote Services")
    if enrollments:
        warning_bits.append("This restore makes %d enrollment code(s) valid again that were used, revoked or deleted since the backup%s."
                            % (len(enrollments), "".join(": " + ", ".join(sorted({e["label"] for e in enrollments if e["label"]})[:10])
                                                         if any(e["label"] for e in enrollments) else "")))
        before_lines.append("Enrollment codes: %d of the backup used, revoked or deleted" % len(enrollments))
        after_lines.append("Enrollment codes: a host can enroll with them until they expire")
    if broadened_families:
        warning_bits.append(
            "This restore broadens %s." % (", ".join(broadened_families))
        )
    if narrowed_families:
        warning_bits.append(
            "This restore narrows %s (may cause DENY ALL / outage)."
            % (", ".join(narrowed_families))
        )

    return {
        "access_broadened": bool(broadened_families or hosts or enrollments),
        "access_narrowed": bool(narrowed_families),
        "requires_confirmation": True,
        "warning": " ".join(warning_bits),
        "families_broadened": broadened_families,
        "families_narrowed": narrowed_families,
        "returning_hosts": hosts,
        "returning_enrollments": enrollments,
        "before": "\n  ".join(before_lines),
        "after": "\n  ".join(after_lines),
        "kind": "restore-access",
    }


def format_restore_access_security_impact(impact: dict) -> str:
    """Public-safe restore security-impact confirmation text."""
    lines = [
        "WARNING:",
        str(impact.get("warning") or "This restore changes access policy posture."),
        "",
        "Access broadened: %s" % ("YES" if impact.get("access_broadened") else "NO"),
        "Access narrowed: %s" % ("YES" if impact.get("access_narrowed") else "NO"),
        "",
        "Before:",
        "  %s" % (impact.get("before") or "-"),
        "",
        "After:",
        "  %s" % (impact.get("after") or "-"),
        "",
        "Continue? [y/N]:",
    ]
    return "\n".join(lines)


def _policy_mode_if_enforced(plane_db, family: str) -> Optional[str]:
    pol = get_access_policy(plane_db, family)
    if str(pol.get("enforcement") or "enabled").lower() != "enabled":
        return None
    mode = str(pol.get("mode") or "").lower()
    return mode if mode in ("blacklist", "whitelist") else None


def _append_unique_rule_ref(
    out: list[dict], *, plane: str, name: str, mode: str
) -> None:
    key = (plane, str(name).lower())
    if any((r["plane"], str(r["name"]).lower()) == key for r in out):
        return
    out.append(
        {
            "plane": plane,
            "name": name,
            "mode": mode,
            "title": _access_family_title(plane),
        }
    )


def _enabled_rules_referencing_network_object(plane_db, name: str) -> list[dict]:
    """Enabled Remote/Internet/AI rules that resolve through this Network Object."""
    obj = plane_db.get_object(name)
    if obj is None:
        return []
    out: list[dict] = []
    for table in ("rule_sources", "rule_destinations"):
        for row in plane_db.conn.execute(
            "SELECT r.plane, r.name FROM %s s "
            "JOIN policy_rules r ON r.id = s.rule_id "
            "WHERE s.ref_kind = 'object' AND s.ref_id = ? AND r.enabled = 1" % table,
            (obj["id"],),
        ):
            mode = _policy_mode_if_enforced(plane_db, row["plane"])
            if mode:
                _append_unique_rule_ref(
                    out, plane=row["plane"], name=row["name"], mode=mode
                )
    # Via Network Groups that contain this object (direct membership).
    for grp in plane_db.conn.execute(
        "SELECT g.name FROM object_group_members m "
        "JOIN object_groups g ON g.id = m.group_id "
        "WHERE m.member_kind = 'object' AND m.member_id = ?",
        (obj["id"],),
    ):
        for ref in _enabled_rules_referencing_network_group(plane_db, grp["name"]):
            _append_unique_rule_ref(
                out, plane=ref["plane"], name=ref["name"], mode=ref["mode"]
            )
    # AI destination object refs (any origin).
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules "
        "WHERE enabled = 1 AND destination_ref_kind = 'object' "
        "AND destination_ref_id = ?",
        (obj["id"],),
    ):
        mode = _policy_mode_if_enforced(plane_db, "ai")
        if mode:
            _append_unique_rule_ref(out, plane="ai", name=row["name"], mode=mode)
    return out


def _enabled_rules_referencing_network_group(
    plane_db, name: str, *, _seen: Optional[set] = None
) -> list[dict]:
    key = str(name).strip().lower()
    seen = _seen if _seen is not None else set()
    if key in seen:
        return []
    seen.add(key)
    grp = plane_db.get_object_group(name)
    if grp is None:
        return []
    out: list[dict] = []
    for table in ("rule_sources", "rule_destinations"):
        for row in plane_db.conn.execute(
            "SELECT r.plane, r.name FROM %s s "
            "JOIN policy_rules r ON r.id = s.rule_id "
            "WHERE s.ref_kind = 'group' AND s.ref_id = ? AND r.enabled = 1" % table,
            (grp["id"],),
        ):
            mode = _policy_mode_if_enforced(plane_db, row["plane"])
            if mode:
                _append_unique_rule_ref(
                    out, plane=row["plane"], name=row["name"], mode=mode
                )
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules "
        "WHERE enabled = 1 AND destination_ref_kind = 'group' "
        "AND destination_ref_id = ?",
        (grp["id"],),
    ):
        mode = _policy_mode_if_enforced(plane_db, "ai")
        if mode:
            _append_unique_rule_ref(out, plane="ai", name=row["name"], mode=mode)
    # Parent groups that include this group as a member.
    for parent in plane_db.conn.execute(
        "SELECT g.name FROM object_group_members m "
        "JOIN object_groups g ON g.id = m.group_id "
        "WHERE m.member_kind = 'group' AND m.member_id = ?",
        (grp["id"],),
    ):
        for ref in _enabled_rules_referencing_network_group(
            plane_db, parent["name"], _seen=seen
        ):
            _append_unique_rule_ref(
                out, plane=ref["plane"], name=ref["name"], mode=ref["mode"]
            )
    return out


def _enabled_rules_referencing_service_object(plane_db, name: str) -> list[dict]:
    obj = get_service_object(plane_db, name)
    if obj is None:
        return []
    out: list[dict] = []
    for row in plane_db.conn.execute(
        "SELECT r.plane, r.name FROM rule_service_refs x "
        "JOIN policy_rules r ON r.id = x.rule_id "
        "WHERE x.ref_kind = 'service_object' AND x.ref_id = ? AND r.enabled = 1",
        (obj["id"],),
    ):
        mode = _policy_mode_if_enforced(plane_db, row["plane"])
        if mode:
            _append_unique_rule_ref(
                out, plane=row["plane"], name=row["name"], mode=mode
            )
    for grp in plane_db.conn.execute(
        "SELECT g.name FROM service_group_members m "
        "JOIN service_groups g ON g.id = m.group_id "
        "WHERE m.service_object_id = ?",
        (obj["id"],),
    ):
        for ref in _enabled_rules_referencing_service_group(plane_db, grp["name"]):
            _append_unique_rule_ref(
                out, plane=ref["plane"], name=ref["name"], mode=ref["mode"]
            )
    return out


def _enabled_rules_referencing_service_group(plane_db, name: str) -> list[dict]:
    grp = get_service_group(plane_db, name)
    if grp is None:
        return []
    out: list[dict] = []
    for row in plane_db.conn.execute(
        "SELECT r.plane, r.name FROM rule_service_refs x "
        "JOIN policy_rules r ON r.id = x.rule_id "
        "WHERE x.ref_kind = 'service_group' AND x.ref_id = ? AND r.enabled = 1",
        (grp["id"],),
    ):
        mode = _policy_mode_if_enforced(plane_db, row["plane"])
        if mode:
            _append_unique_rule_ref(
                out, plane=row["plane"], name=row["name"], mode=mode
            )
    return out


def _enabled_rules_referencing_permission_object(plane_db, name: str) -> list[dict]:
    obj = get_permission_object(plane_db, name)
    if obj is None:
        return []
    out: list[dict] = []
    mode = _policy_mode_if_enforced(plane_db, "ai")
    if not mode:
        return out
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules "
        "WHERE enabled = 1 AND permission_ref_kind = 'permission_object' "
        "AND permission_ref_id = ?",
        (obj["id"],),
    ):
        _append_unique_rule_ref(out, plane="ai", name=row["name"], mode=mode)
    for grp in plane_db.conn.execute(
        "SELECT g.name FROM permission_group_members m "
        "JOIN permission_groups g ON g.id = m.group_id "
        "WHERE m.permission_object_id = ?",
        (obj["id"],),
    ):
        for ref in _enabled_rules_referencing_permission_group(plane_db, grp["name"]):
            _append_unique_rule_ref(
                out, plane=ref["plane"], name=ref["name"], mode=ref["mode"]
            )
    return out


def _enabled_rules_referencing_permission_group(plane_db, name: str) -> list[dict]:
    grp = get_permission_group(plane_db, name)
    if grp is None:
        return []
    out: list[dict] = []
    mode = _policy_mode_if_enforced(plane_db, "ai")
    if not mode:
        return out
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules "
        "WHERE enabled = 1 AND permission_ref_kind = 'permission_group' "
        "AND permission_ref_id = ?",
        (grp["id"],),
    ):
        _append_unique_rule_ref(out, plane="ai", name=row["name"], mode=mode)
    return out


def _member_sets_equal(before: list[str], after: list[str]) -> bool:
    return {str(x).strip().lower() for x in before} == {
        str(x).strip().lower() for x in after
    }


def _member_set_expanded(before: list[str], after: list[str]) -> bool:
    b = {str(x).strip().lower() for x in before}
    a = {str(x).strip().lower() for x in after}
    return not a.issubset(b)


def _referenced_selector_impact_from_rules(
    refs: list[dict],
    *,
    resource_label: str,
    resource_name: str,
    blacklist_broadens: bool,
    whitelist_broadens: bool,
) -> Optional[dict]:
    if not refs:
        return None
    if not blacklist_broadens and not whitelist_broadens:
        return None
    affected = []
    families = []
    for ref in refs:
        mode = ref["mode"]
        if mode == "blacklist" and blacklist_broadens:
            affected.append("%s:%s" % (ref["plane"], ref["name"]))
            families.append(ref["title"])
        elif mode == "whitelist" and whitelist_broadens:
            affected.append("%s:%s" % (ref["plane"], ref["name"]))
            families.append(ref["title"])
    if not affected:
        return None
    family_text = ", ".join(sorted(set(families)))
    return {
        "access_broadened": True,
        "access_narrowed": False,
        "requires_confirmation": True,
        "warning": (
            "This change may broaden %s by mutating referenced %s '%s' "
            "used by enabled Access Rule(s)."
            % (family_text, resource_label, resource_name)
        ),
        "affected_rules": affected,
        "before": "enabled Rule(s) reference current selector definition",
        "after": "mutated selector definition / previously denied flows may ALLOW",
    }


def referenced_selector_mutation_security_impact(
    plane_db,
    *,
    kind: str,
    name: str,
    value: Optional[str] = None,
    members: Optional[list[str]] = None,
    type: Optional[str] = None,
    port: Optional[int] = None,
    permissions: Optional[list[str]] = None,
) -> Optional[dict]:
    """Security impact when mutating reusable selectors referenced by enabled Rules.

    BLACKLIST: any semantic shrink/replace of a referenced selector requires
    confirmation (conservative when exact subset proof is impractical).
    WHITELIST: confirmation only when the effective match set expands.
    Semantic NO CHANGE returns None.
    """
    kind = str(kind or "").strip().lower()
    name = str(name or "").strip()
    if not name:
        return None

    if kind == "network-object":
        existing = plane_db.get_object(name)
        if existing is None or value is None:
            return None
        from drlink_control_plane import normalize_object_value

        current_vals = plane_db._object_values(existing["id"])
        try:
            desired = normalize_object_value(existing["type"], value)
        except ControlPlaneError:
            return None
        if current_vals[:1] == [desired]:
            return None
        refs = _enabled_rules_referencing_network_object(plane_db, name)
        # Value replace changes the concrete match leaf for both modes.
        return _referenced_selector_impact_from_rules(
            refs,
            resource_label="Network Object",
            resource_name=name,
            blacklist_broadens=True,
            whitelist_broadens=True,
        )

    if kind == "network-group":
        existing = plane_db.get_object_group(name)
        if existing is None or members is None:
            return None
        current = [
            str(m["name"])
            for m in plane_db._expand_group_members(existing["id"], set())
        ]
        desired = [str(m) for m in members]
        if _member_sets_equal(current, desired):
            return None
        refs = _enabled_rules_referencing_network_group(plane_db, name)
        return _referenced_selector_impact_from_rules(
            refs,
            resource_label="Network Group",
            resource_name=name,
            # Conservative: any membership change on enabled BLACKLIST selectors.
            blacklist_broadens=True,
            whitelist_broadens=_member_set_expanded(current, desired),
        )

    if kind == "service-object":
        existing = get_service_object(plane_db, name)
        if existing is None or port is None:
            return None
        stype = str(type or existing["type"]).strip().lower()
        if str(existing["type"]) == stype and int(existing["port"]) == int(port):
            return None
        refs = _enabled_rules_referencing_service_object(plane_db, name)
        return _referenced_selector_impact_from_rules(
            refs,
            resource_label="Service Object",
            resource_name=name,
            blacklist_broadens=True,
            whitelist_broadens=True,
        )

    if kind == "service-group":
        existing = get_service_group(plane_db, name)
        if existing is None or members is None:
            return None
        current = [
            r["name"]
            for r in plane_db.conn.execute(
                "SELECT s.name FROM service_group_members m "
                "JOIN service_objects s ON s.id = m.service_object_id "
                "WHERE m.group_id = ?",
                (existing["id"],),
            )
        ]
        desired = [str(m) for m in members]
        if _member_sets_equal(current, desired):
            return None
        refs = _enabled_rules_referencing_service_group(plane_db, name)
        return _referenced_selector_impact_from_rules(
            refs,
            resource_label="Service Group",
            resource_name=name,
            blacklist_broadens=True,
            whitelist_broadens=_member_set_expanded(current, desired),
        )

    if kind == "permission-object":
        existing = get_permission_object(plane_db, name)
        if existing is None or permissions is None:
            return None
        current = [
            r["permission"]
            for r in plane_db.conn.execute(
                "SELECT permission FROM permission_object_members "
                "WHERE permission_object_id = ?",
                (existing["id"],),
            )
        ]
        desired = [str(p).strip().lower() for p in permissions]
        if _member_sets_equal(current, desired):
            return None
        refs = _enabled_rules_referencing_permission_object(plane_db, name)
        return _referenced_selector_impact_from_rules(
            refs,
            resource_label="Permission Object",
            resource_name=name,
            # Conservative: any permission-list change on enabled BLACKLIST selectors.
            blacklist_broadens=True,
            whitelist_broadens=_member_set_expanded(current, desired),
        )

    if kind == "permission-group":
        existing = get_permission_group(plane_db, name)
        if existing is None or members is None:
            return None
        current = [
            r["name"]
            for r in plane_db.conn.execute(
                "SELECT p.name FROM permission_group_members m "
                "JOIN permission_objects p ON p.id = m.permission_object_id "
                "WHERE m.group_id = ?",
                (existing["id"],),
            )
        ]
        desired = [str(m) for m in members]
        if _member_sets_equal(current, desired):
            return None
        refs = _enabled_rules_referencing_permission_group(plane_db, name)
        return _referenced_selector_impact_from_rules(
            refs,
            resource_label="Permission Group",
            resource_name=name,
            blacklist_broadens=True,
            whitelist_broadens=_member_set_expanded(current, desired),
        )

    return None


def reset_access_policy(plane_db, family: str, *, confirm: Optional[bool] = None) -> dict:
    plane = _plane_key(family)
    title = {
        "remote": "Remote Access",
        "internet": "Internet Access",
        "ai": "AI Access",
    }[plane]
    pol = get_access_policy(plane_db, plane)
    if plane == "ai":
        rule_count = int(plane_db.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0] or 0)
    else:
        rule_count = int(
            plane_db.conn.execute(
                "SELECT COUNT(*) FROM policy_rules WHERE plane = ?", (plane,)
            ).fetchone()[0]
            or 0
        )

    def write():
        if plane == "ai":
            plane_db.conn.execute("DELETE FROM ai_policy_rules")
        else:
            ids = [
                r["id"]
                for r in plane_db.conn.execute(
                    "SELECT id FROM policy_rules WHERE plane = ?", (plane,)
                )
            ]
            for rid in ids:
                plane_db.conn.execute("DELETE FROM rule_sources WHERE rule_id = ?", (rid,))
                plane_db.conn.execute("DELETE FROM rule_destinations WHERE rule_id = ?", (rid,))
                plane_db.conn.execute("DELETE FROM rule_services WHERE rule_id = ?", (rid,))
                plane_db.conn.execute("DELETE FROM rule_service_refs WHERE rule_id = ?", (rid,))
            plane_db.conn.execute("DELETE FROM policy_rules WHERE plane = ?", (plane,))
        plane_db.conn.execute(
            "UPDATE access_policies SET mode = NULL, enforcement = 'enabled', "
            "row_version = row_version + 1, updated_at = ? WHERE plane = ?",
            (utc_now_iso(), plane),
        )
        return {"entity": {"type": "%s-access" % plane, "id": plane, "name": "policy"}, "operation": "reset"}

    impact = {
        "warning": "This will remove the %s policy mode and all %s rules. Without a policy this plane denies "
                   "everything (DENY ALL)." % (title, title),
        "effective": "DENY",
        "access_broadened": False,
        "access_narrowed": True,
        "requires_confirmation": True,
        "before": "mode=%s rules=%s enforcement=%s" % (pol.get("mode") or "none", rule_count, pol.get("enforcement")),
        "after": "mode removed / rules removed / effective result after reset: DENY",
    }
    return plane_db._mutate(
        "unset %s-access policy" % ("ai" if plane == "ai" else plane),
        "reset policy",
        write,
        confirm=confirm,
        impact=impact,
    )


def ensure_policy_mode(plane_db, family: str, mode: Optional[str], *, oneshot: bool) -> str:
    plane = _plane_key(family)
    pol = get_access_policy(plane_db, plane)
    wanted = str(mode or "").strip().lower() or None
    if wanted is not None and wanted not in POLICY_MODES:
        raise ControlPlaneError("mode must be blacklist or whitelist")
    if plane in ("internet", "ai"):
        if wanted == "blacklist":
            raise ControlPlaneError(
                "%s is deny-by-default and supports WHITELIST mode only.\n\nNo changes were applied."
                % _access_family_title(plane)
            )
        if str(pol.get("mode") or "").lower() == "blacklist":
            raise ControlPlaneError(
                "%s contains an unsupported BLACKLIST policy. Reset the policy and recreate it in WHITELIST mode.\n\nNo changes were applied."
                % _access_family_title(plane)
            )
    if pol["mode"] is None:
        if wanted is None:
            if oneshot:
                raise ControlPlaneError(
                    cli_error(
                        "No Policy Mode exists yet.",
                        expected=("mode whitelist on the first one-shot Rule" if plane in ("internet", "ai") else "mode blacklist|whitelist on the first one-shot Rule"),
                    )
                )
            raise ControlPlaneError("Policy mode is required")
        with plane_db.batch():
            plane_db.conn.execute(
                "UPDATE access_policies SET mode = ?, row_version = row_version + 1, updated_at = ? WHERE plane = ?",
                (wanted, utc_now_iso(), plane),
            )
        return wanted
    if wanted is not None and wanted != pol["mode"]:
        title = {
            "remote": "Remote Access",
            "internet": "Internet Access",
            "ai": "AI Access",
        }[plane]
        raise ControlPlaneError(
            "ERROR:\n%s is already configured in %s mode.\n\n"
            "The requested command specifies %s.\n\n"
            "Reset the %s policy before configuring a different mode.\n"
            "The reset removes its Rules: sudo drlink unset %s-access policy\n\n"
            "No changes were applied."
            % (title, pol["mode"].upper(), wanted.upper(), title, plane)
        )
    return pol["mode"]


def effective_policy_result(
    mode: Optional[str], enforcement: str, matched: bool, *, plane: str = "remote"
) -> str:
    """Return the effective decision for one policy plane.

    A plane that is stopped (``disabled``) denies everything, on every plane.
    Without a policy every plane denies. Internet Access and AI Access ALLOW
    only by an enabled WHITELIST rule match; Remote Access also when its Rules
    are bypassed. Unknown state always DENYs.
    """
    plane_n = _plane_key(plane)
    mode_n = str(mode or "").strip().lower() or None
    enforcement_n = str(enforcement or "enabled").strip().lower()
    if plane_n in ("internet", "ai"):
        if enforcement_n != "enabled":
            return "DENY"
        if mode_n != "whitelist":
            return "DENY"
        return "ALLOW" if matched else "DENY"
    if enforcement_n == "bypassed":
        return "ALLOW"
    if enforcement_n != "enabled":
        return "DENY"
    if mode_n == "blacklist":
        return "DENY" if matched else "ALLOW"
    if mode_n == "whitelist":
        return "ALLOW" if matched else "DENY"
    return "DENY"


def restricted_policy_readiness(
    plane: str, mode: Optional[str], enforcement: str
) -> tuple[str, Optional[str]]:
    """Describe fail-closed Internet/AI policy readiness for public output."""
    plane_n = _plane_key(plane)
    if plane_n not in ("internet", "ai"):
        return "READY", None
    mode_n = str(mode or "").strip().lower() or None
    enforcement_n = str(enforcement or "enabled").strip().lower()
    if mode_n is None:
        return "FAIL CLOSED (NO POLICY)", None
    if mode_n != "whitelist":
        resource = "internet-access" if plane_n == "internet" else "ai-access"
        return (
            "FAIL CLOSED (UNSUPPORTED MODE)",
            "unset %s policy; then configure enabled WHITELIST rule(s)." % resource,
        )
    if enforcement_n != "enabled":
        return "DISABLED (DENY ALL)", None
    return "READY", None


# ---------------------------------------------------------------------------
# Network objects / groups
# ---------------------------------------------------------------------------


def display_network_type(store_type: str) -> str:
    return NETWORK_DISPLAY.get(str(store_type), str(store_type))


def _reviewed_row(table: str, row) -> Optional[dict]:
    """The version that the caller read and showed: a change made since then is not overwritten."""
    return None if row is None else {"rows": [(table, row["id"], int(row["row_version"]))]}


def _refuse_concurrent_creation(now, reviewed) -> None:
    if now is not None and reviewed is None:
        from drlink_control_plane import ConcurrencyError
        raise ConcurrencyError("Another administrator created it while you were editing.\nNo changes were applied.\n"
                               "Review current state and retry.")


def _refuse_existing(plane_db, kind: str, name: str) -> None:
    """``create_only``: a new definition never replaces the one that somebody else stored meanwhile."""
    label, table, scope = NAME_TABLES[kind]
    row = plane_db.conn.execute("SELECT name FROM %s WHERE name = ? COLLATE NOCASE%s" % (table, scope), (name,)).fetchone()
    if row is not None:
        from drlink_control_plane import ConcurrencyError
        raise ConcurrencyError("%s '%s' exists meanwhile; somebody else created it.\nNo changes were applied.\n"
                               "Use the existing one, or choose another name." % (label, row["name"]))


def _refuse_empty_list(plane_db, kind: str, name: str, field: str, values) -> None:
    """An empty value comes from a variable that is not set. A Bundle or Wizard shows an empty list in its review."""
    if not values and not getattr(plane_db, "_batch_mode", False):
        raise ControlPlaneError("ERROR:\nThe value of %s is empty.\n\nGive at least one, or delete it with: unset %s %s\n\n"
                                "No changes were applied." % (field, kind, name))


_NEW_OBJECT_FIELDS = {
    "network-object": ("type", "value"), "network-group": ("members",),
    "service-object": ("type", "port", "application"), "service-group": ("members",),
    "permission-object": ("permissions",), "permission-group": ("members",),
}


def create_new_objects(plane_db, objects) -> None:
    """Store the new definitions that a primary change depends on, inside its transaction.

    Each is ``{"kind", "name", **fields}``, in creation order. ``"reuse": True`` accepts an existing
    object with the same definition; every other existing name is refused.
    """
    setters = {"network-object": set_network_object, "network-group": set_network_group,
               "service-object": set_service_object, "service-group": set_service_group,
               "permission-object": set_permission_object, "permission-group": set_permission_group}
    if objects and not plane_db.conn.in_transaction:
        raise ControlPlaneError("New objects are stored only together with the change that needs them.")
    with plane_db.batch():
        for item in objects or ():
            kind, name = item["kind"], item["name"]
            fields = {key: item[key] for key in _NEW_OBJECT_FIELDS[kind] if item.get(key) is not None}
            if item.get("reuse") and _same_stored_object(plane_db, kind, name, fields):
                continue
            setters[kind](plane_db, name, oneshot=True, create_only=True, **fields)


def _same_stored_object(plane_db, kind: str, name: str, fields: dict) -> bool:
    if kind == "service-object":
        row = get_service_object(plane_db, name)
        return row is not None and row["type"] == fields["type"] and int(row["port"]) == int(fields["port"]) and (
            fields.get("application") in (None, row["application"]))
    if kind == "network-object":
        from drlink_control_plane import normalize_object_value

        row = plane_db.get_object(name)
        store = NETWORK_STORE[str(fields["type"]).lower()]
        return row is not None and row["type"] == store and [
            r["normalized"] for r in plane_db.conn.execute("SELECT normalized FROM object_values WHERE object_id = ?", (row["id"],))
        ] == [normalize_object_value(store, fields["value"])]
    return False


def _definition_versions(plane_db, kind: str, name: str):
    """What a selector means now: its own identity and version, and those of every member."""
    if kind == "network":
        if name in (SERVER_SELF_TARGET, TRUSTED_MANAGED_HOSTS_TARGET):
            return name
        if name.startswith(MANAGED_HOST_GROUP_PREFIX):
            return _semantic_network_ref(plane_db.conn, MANAGED_HOST_GROUP_KIND, name[len(MANAGED_HOST_GROUP_PREFIX):])
        top = [("object", plane_db.get_object(name)), ("group", plane_db.get_object_group(name))]
        members = lambda row: plane_db._expand_group_members(row["id"], set())
    else:
        objects, groups, table, column = {
            "service": ("service_objects", "service_groups", "service_group_members", "service_object_id"),
            "permission": ("permission_objects", "permission_groups", "permission_group_members", "permission_object_id"),
        }[kind]
        top = [(what, plane_db.conn.execute("SELECT * FROM %s WHERE name = ? COLLATE NOCASE" % where, (name,)).fetchone())
               for what, where in (("object", objects), ("group", groups))]
        members = lambda row: plane_db.conn.execute(
            "SELECT o.* FROM %s m JOIN %s o ON o.id = m.%s WHERE m.group_id = ?" % (table, objects, column), (row["id"],)).fetchall()

    def version(row):
        # An address that a Managed Host reports about itself is no change of the definition.
        return row["id"], 0 if kind == "network" and "type" in row.keys() and row["type"] == "managed_endpoint" else int(row["row_version"])
    return [(what, version(row), sorted(map(version, members(row))) if what == "group" else [])
            for what, row in top if row is not None] or None


def review_definitions(plane_db, refs) -> dict:
    """Remember what the selectors shown in a Review mean: ``refs`` are ("network"|"service"|"permission", NAME)."""
    return {(kind, str(name).casefold()): _definition_versions(plane_db, kind, str(name)) for kind, name in refs if name}


def refuse_changed_definitions(plane_db, reviewed: dict) -> None:
    """First in the write transaction: what was reviewed is what is saved."""
    from drlink_control_plane import ConcurrencyError

    for (kind, name), before in (reviewed or {}).items():
        if _definition_versions(plane_db, kind, name) != before:
            raise ConcurrencyError("'%s' was changed by somebody else since you reviewed it.\nNo changes were applied.\n"
                                   "Review the current state and try again." % name)


def _refuse_group_that_a_rule_cannot_use(plane_db, group_id: str, name: str) -> None:
    """A Rule accepted this group with its earlier members; the new ones have to fit the same places."""
    for field, table in (("source", "rule_sources"), ("destination", "rule_destinations")):
        for row in plane_db.conn.execute(
            "SELECT r.name, r.plane FROM %s x JOIN policy_rules r ON r.id = x.rule_id "
            "WHERE x.ref_kind = 'group' AND x.ref_id = ? ORDER BY r.name" % table, (group_id,)
        ).fetchall():
            try:
                _resolve_network_selector(plane_db, name, plane=row["plane"], field=field)
            except ControlPlaneError as exc:
                raise ControlPlaneError("%s\n\n%s Access Rule '%s' uses this group as its %s." % (
                    exc, "Remote" if row["plane"] == "remote" else "Internet", row["name"], field)) from None


def set_network_object(
    plane_db,
    name: str,
    *,
    type: Optional[str] = None,
    value: Optional[str] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    create_only: bool = False,
) -> dict:
    from drlink_control_plane import normalize_object_value

    name = validate_public_name(name, "Network Object name")
    if create_only:
        _refuse_existing(plane_db, "network-object", name)
    existing = plane_db.get_object(name)
    if existing and existing["origin"] == "managed":
        raise ControlPlaneError(
            cli_error(
                "Network Object '%s' is a Managed Host." % name,
                next_step="Use:\n  unset managed-host %s" % name,
            )
        )
    if oneshot:
        if existing:
            # Existing-resource partial edit: omitted type keeps current type;
            # value is required for a mutation; type may be restated only when
            # it matches the existing store type.
            if value is None:
                raise ControlPlaneError(
                    cli_error(
                        "Network Object is incomplete.",
                        expected="  value",
                    )
                )
            if type:
                public = str(type).strip().lower()
                if public not in NETWORK_PUBLIC_TYPES:
                    raise ControlPlaneError("Network Object type must be ip, cidr, or fqdn")
                store = NETWORK_STORE[public]
                if existing["type"] != store:
                    raise ControlPlaneError(
                        cli_error("Cannot change Network Object type after creation.")
                    )
            else:
                store = existing["type"]
            # Validate value before any authoritative mutation so failed one-shots
            # leave existence/revision/policy unchanged.
            normalize_object_value(store, value)
            impact = referenced_selector_mutation_security_impact(
                plane_db, kind="network-object", name=name, value=value
            )
            # Capture the version before confirmation and runtime preparation.
            # Two writers that reviewed the same object cannot both overwrite it.
            result = plane_db.replace_object_value(
                name, value, confirm=confirm, impact=impact,
                expected_row_version=int(existing["row_version"]),
            )
            out = {
                "operation": (
                    "no_change" if isinstance(result, dict)
                    and result.get("operation") == "noop" else "update"
                ),
                "name": name,
            }
            if isinstance(result, dict) and "revision" in result:
                out["revision"] = result["revision"]
            return out

        if not type or value is None:
            missing = []
            if not type:
                missing.append("type")
            if value is None:
                missing.append("value")
            raise ControlPlaneError(
                cli_error(
                    "Network Object is incomplete.",
                    expected="\n".join("  %s" % m for m in missing),
                )
            )
        public = str(type).strip().lower()
        if public not in NETWORK_PUBLIC_TYPES:
            raise ControlPlaneError("Network Object type must be ip, cidr, or fqdn")
        store = NETWORK_STORE[public]
        # Validate value before any authoritative mutation so failed one-shots
        # leave existence/revision/policy unchanged.
        normalized = normalize_object_value(store, value)
        assert_network_public_name_available(plane_db, name, creating="object")

        def write_create():
            assert_network_public_name_available(plane_db, name, creating="object")
            _refuse_concurrent_creation(plane_db.get_object(name), None)
            oid = _new_id("obj")
            now = utc_now_iso()
            plane_db.conn.execute(
                "INSERT INTO objects(id, name, type, origin, description, status, row_version, "
                "created_at, updated_at) VALUES (?, ?, ?, 'static', '', 'active', 1, ?, ?)",
                (oid, name, store, now, now),
            )
            plane_db.conn.execute(
                "INSERT INTO object_values(object_id, value, normalized) VALUES (?, ?, ?)",
                (oid, value.strip(), normalized),
            )
            return {
                "entity": {"type": "object", "id": oid, "name": name},
                "operation": "create",
                "after": normalized,
            }

        result = plane_db._mutate(
            "set network-object %s" % name, "create network object", write_create
        )
        out = {"operation": "create", "name": name}
        if isinstance(result, dict) and "revision" in result:
            out["revision"] = result["revision"]
        return out
    if type and value is not None:
        return set_network_object(
            plane_db, name, type=type, value=value, oneshot=True, confirm=confirm, create_only=create_only
        )
    raise ControlPlaneError("Interactive Network Object wizard requires a TTY session")


def unset_network_object(plane_db, name: str, *, confirm: Optional[bool] = None) -> dict:
    name = validate_public_name(name, "Network Object name")
    obj = plane_db.get_object(name)
    if not obj:
        raise ControlPlaneError(cli_error("Network Object '%s' was not found." % name))
    if obj["origin"] == "managed" or obj["type"] == "managed_endpoint":
        raise ControlPlaneError(
            cli_error(
                "Network Object '%s' is a Managed Host." % name,
                next_step="Use:\n  unset managed-host %s" % name,
            )
        )
    refs = plane_db.object_references(name)
    if refs:
        lines = ["References:"]
        for r in refs:
            lines.append("  %s" % (r.get("display") or r.get("kind")))
        raise ControlPlaneError(
            "ERROR:\nNetwork Object '%s' is still referenced.\n\n%s\n\nNo changes were applied."
            % (name, "\n".join(lines))
        )
    return plane_db.unset_object(name, confirm=confirm, public_label="Network Object")


def list_network_objects(plane_db) -> list[dict]:
    rows = []
    for obj in plane_db.list_objects():
        if obj["type"] not in ("host", "network", "fqdn", "managed_endpoint"):
            continue
        values = obj.get("values") or []
        rows.append(
            {
                "name": obj["name"],
                "type": display_network_type(obj["type"]),
                "value": values[0] if values else "-",
                "origin": obj.get("origin"),
            }
        )
    return rows


def set_network_group(
    plane_db,
    name: str,
    *,
    members: Optional[list[str]] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    create_only: bool = False,
) -> dict:
    name = validate_public_name(name, "Network Group name")
    if create_only:
        _refuse_existing(plane_db, "network-group", name)
    if oneshot or members is not None:
        if members is None:
            raise ControlPlaneError(
                cli_error("Network Group is incomplete.", expected="  members")
            )
        member_list = list(members)
        _refuse_empty_list(plane_db, "network-group", name, "members", member_list)
        existing_pre = plane_db.get_object_group(name)
        impact = referenced_selector_mutation_security_impact(
            plane_db, kind="network-group", name=name, members=member_list
        )
        if existing_pre is not None:
            current_members = [
                str(m["name"])
                for m in plane_db._expand_group_members(existing_pre["id"], set())
            ]
            if _member_sets_equal(current_members, member_list):
                return {"operation": "noop", "name": name}

        def write():
            # Validate all member refs before any authoritative mutation so a
            # failed edit cannot broaden WHITELIST via partial membership.
            desired = []
            for mem in member_list:
                kind, ref = plane_db.resolve_ref(mem)
                if kind != "object":
                    raise ControlPlaneError("Network Group members must be Network Objects")
                desired.append((kind, ref["id"], mem))

            existing = plane_db.get_object_group(name)
            _refuse_concurrent_creation(existing, existing_pre)
            now = utc_now_iso()
            if existing:
                gid = existing["id"]
                plane_db.conn.execute(
                    "DELETE FROM object_group_members WHERE group_id = ?", (gid,)
                )
                plane_db.conn.execute(
                    "UPDATE object_groups SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (now, gid),
                )
                op = "update"
            else:
                assert_network_public_name_available(plane_db, name, creating="group")
                gid = _new_id("ogp")
                plane_db.conn.execute(
                    "INSERT INTO object_groups(id, name, description, row_version, created_at, updated_at) "
                    "VALUES (?, ?, '', 1, ?, ?)",
                    (gid, name, now, now),
                )
                op = "create"
            for kind, member_id, _mem in desired:
                plane_db.conn.execute(
                    "INSERT OR IGNORE INTO object_group_members(group_id, member_kind, member_id) "
                    "VALUES (?, ?, ?)",
                    (gid, kind, member_id),
                )
            _refuse_group_that_a_rule_cannot_use(plane_db, gid, name)
            return {
                "entity": {"type": "object-group", "id": gid, "name": name},
                "operation": op,
            }

        result = plane_db._mutate(
            "set network-group %s" % name,
            "set network group",
            write,
            impact=impact,
            expected=_reviewed_row("object_groups", existing_pre),
            confirm=confirm,
        )
        out = {"operation": "set", "name": name}
        if isinstance(result, dict) and "revision" in result:
            out["revision"] = result["revision"]
        return out
    raise ControlPlaneError("Interactive Network Group wizard requires a TTY session")


# ---------------------------------------------------------------------------
# Service objects / groups
# ---------------------------------------------------------------------------


def get_service_object(plane_db, name: str):
    return plane_db.conn.execute(
        "SELECT * FROM service_objects WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()


def get_service_group(plane_db, name: str):
    return plane_db.conn.execute(
        "SELECT * FROM service_groups WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()


def validate_service_object_port(value: object) -> int:
    """Validate public Service Object port inputs without exposing raw values.

    Both one-shot CLI inputs and internal callers must use the same 1..65535
    contract. Avoid leaking Python int() errors or attacker-controlled tokens
    into public diagnostics.
    """
    message = (
        "Service Object port must be an integer from 1 to 65535. "
        "Use: set service-object <NAME> type <tcp|udp|fixed-tcp> port <PORT>."
    )
    try:
        if isinstance(value, bool):
            raise ValueError("boolean is not a port")
        port = int(str(value).strip())
    except (TypeError, ValueError, OverflowError):
        raise ControlPlaneError(message) from None
    if port < 1 or port > 65535:
        raise ControlPlaneError(message)
    return port


def validate_service_application(stype: str, application: str) -> str:
    """Application intent is descriptive and valid only for ordinary TCP."""
    if not isinstance(application, str) or application not in ("tcp", "http", "https"):
        raise ControlPlaneError("Service Object application must be tcp, http, or https")
    if stype != "tcp":
        raise ControlPlaneError("Service Object application requires ordinary TCP")
    return application


def _with_affected_remote_services(impact, refs, name: str, old_port, new_port) -> Optional[dict]:
    """The Remote Services that connect to another port of their target from now on."""
    moved = sorted({str(ref.get("display")) for ref in refs if ref.get("section") == "Remote Services"})
    if not moved or int(old_port) == int(new_port):
        return impact
    out = dict(impact or {"access_broadened": False, "access_narrowed": False, "affected_rules": []})
    out["requires_confirmation"] = True
    out["affected_remote_services"] = moved
    text = "Service Object '%s' is used by %d Remote Service(s), which then connect to port %s instead of %s:\n%s" % (
        name, len(moved), new_port, old_port, "\n".join("  %s" % item for item in moved))
    out["warning"] = "%s\n%s" % (out["warning"], text) if out.get("warning") else text
    out.setdefault("before", "Target port %s" % old_port)
    out.setdefault("after", "Target port %s; public ports stay the same" % new_port)
    return out


def set_service_object(
    plane_db,
    name: str,
    *,
    type: Optional[str] = None,
    port: Optional[int] = None,
    application: Optional[str] = None,
    clear_application: bool = False,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    create_only: bool = False,
) -> dict:
    name = validate_public_name(name, "Service Object name")
    if create_only:
        _refuse_existing(plane_db, "service-object", name)
    existing = get_service_object(plane_db, name)
    # Only explicit new application intent supplies defaults. Never infer web
    # semantics from a name or port, or change an existing object's port.
    if oneshot and existing is None and application in ("http", "https"):
        if type is None:
            type = "tcp"
        if port is None and type == "tcp":
            port = 80 if application == "http" else 443
    if oneshot or (type and port is not None) or (existing and port is not None):
        if existing:
            # Existing-resource partial edit: omitted type keeps current type;
            # port is required for a mutation.
            if port is None and application is not None:
                port = int(existing['port'])
            if port is None:
                raise ControlPlaneError(
                    cli_error("Service Object is incomplete.", expected="  port")
                )
            if type:
                stype = str(type).strip().lower()
                if stype not in SERVICE_TYPES:
                    raise ControlPlaneError("Service Object type must be tcp, udp, or fixed-tcp")
            else:
                stype = str(existing["type"])
        else:
            if not type or port is None:
                missing = []
                if not type:
                    missing.append("type")
                if port is None:
                    missing.append("port")
                raise ControlPlaneError(
                    cli_error(
                        "Service Object is incomplete.",
                        expected="\n".join("  %s" % m for m in missing),
                    )
                )
            stype = str(type).strip().lower()
            if stype not in SERVICE_TYPES:
                raise ControlPlaneError("Service Object type must be tcp, udp, or fixed-tcp")
        port = validate_service_object_port(port)
        if application is not None:
            app = validate_service_application(stype, application)
        else:
            app = existing["application"] if existing and stype == "tcp" and not clear_application else None
        if existing:
            refs = service_object_references(plane_db, name)
            if existing["type"] != stype and refs:
                # Cross-class or UDP mutation when referenced by Remote Services
                remote_refs = [r for r in refs if r.get("kind") == "remote-service"]
                if remote_refs and (
                    {existing["type"], stype} == {"tcp", "fixed-tcp"}
                    or stype == "udp"
                    or existing["type"] == "udp"
                ):
                    lines = ["References:"]
                    for r in remote_refs:
                        lines.append("  %s" % r.get("display"))
                    raise ControlPlaneError(
                        "ERROR:\nService Object '%s' is referenced by Remote Services and cannot\n"
                        "change from %s to %s.\n\n%s\n\nNo changes were applied."
                        % (name, existing["type"].upper(), stype.upper(), "\n".join(lines))
                    )
                if refs and existing["type"] != stype:
                    raise ControlPlaneError(
                        cli_error(
                            "Service Object '%s' is still referenced and cannot change type." % name,
                            expected="\n".join("  %s" % r.get("display") for r in refs),
                        )
                    )

            impact = referenced_selector_mutation_security_impact(
                plane_db,
                kind="service-object",
                name=name,
                type=stype,
                port=port,
            )
            if impact is None and str(existing["type"]) == stype and int(existing["port"]) == int(port) and existing["application"] == app:
                return {"operation": "noop", "name": name}
            impact = _with_affected_remote_services(impact, refs, name, existing["port"], port)

            def write():
                plane_db.conn.execute(
                    "UPDATE service_objects SET type = ?, port = ?, application = ?, row_version = row_version + 1, "
                    "updated_at = ? WHERE id = ?",
                    (stype, port, app, utc_now_iso(), existing["id"]),
                )
                # Keep policy enforcement aligned with the reusable Service Object:
                # rematerialize every Remote/Internet rule that references this object
                # (directly or via a Service Group).
                if existing["type"] != stype or int(existing["port"]) != port:
                    rematerialize_dependent_rules_for_service_object(plane_db, existing["id"])
                # A failed publication refresh must abort the whole edit: _mutate rolls
                # the object change back so object and published target never diverge.
                from drlink_upgrade_reconcile import (
                    rematerialize_published_targets_for_service_object,
                )

                if existing["type"] != stype or int(existing["port"]) != port:
                    rematerialize_published_targets_for_service_object(plane_db, existing["id"])
                return {"entity": {"type": "service-object", "id": existing["id"], "name": name}, "operation": "update"}

            return plane_db._mutate(
                "set service-object %s" % name,
                "set service object",
                write,
                impact=impact,
                confirm=confirm,
                expected=_reviewed_row("service_objects", existing),
            )

        assert_service_public_name_available(plane_db, name, creating="object")

        def write_create():
            assert_service_public_name_available(plane_db, name, creating="object")
            _refuse_concurrent_creation(get_service_object(plane_db, name), None)
            oid = _new_id("sobj")
            now = utc_now_iso()
            plane_db.conn.execute(
                "INSERT INTO service_objects(id, name, type, port, application, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, '', 1, ?, ?)",
                (oid, name, stype, port, app, now, now),
            )
            return {"entity": {"type": "service-object", "id": oid, "name": name}, "operation": "create"}

        return plane_db._mutate("set service-object %s" % name, "create service object", write_create)
    raise ControlPlaneError("Interactive Service Object wizard requires a TTY session")


def _service_object_wire_protocol(sobj) -> str:
    return "tcp" if sobj["type"] in ("tcp", "fixed-tcp") else "udp"


def rematerialize_rule_services(plane_db, rule_id: str) -> None:
    """Rebuild materialized rule_services from current rule_service_refs + definitions."""
    with plane_db.batch():
        plane_db.conn.execute("DELETE FROM rule_services WHERE rule_id = ?", (rule_id,))
        for ref in plane_db.conn.execute(
            "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ?", (rule_id,)
        ):
            if ref["ref_kind"] == "service_object":
                sobj = plane_db.conn.execute(
                    "SELECT type, port FROM service_objects WHERE id = ?", (ref["ref_id"],)
                ).fetchone()
                if not sobj:
                    continue
                plane_db.conn.execute(
                    "INSERT OR IGNORE INTO rule_services(rule_id, protocol, port) VALUES (?, ?, ?)",
                    (rule_id, _service_object_wire_protocol(sobj), int(sobj["port"])),
                )
            elif ref["ref_kind"] == "service_group":
                for member in plane_db.conn.execute(
                    "SELECT s.type AS type, s.port AS port FROM service_group_members m "
                    "JOIN service_objects s ON s.id = m.service_object_id WHERE m.group_id = ?",
                    (ref["ref_id"],),
                ):
                    plane_db.conn.execute(
                        "INSERT OR IGNORE INTO rule_services(rule_id, protocol, port) VALUES (?, ?, ?)",
                        (rule_id, _service_object_wire_protocol(member), int(member["port"])),
                    )


def rematerialize_dependent_rules_for_service_object(plane_db, sobj_id: str) -> None:
    rule_ids = {
        row["rule_id"]
        for row in plane_db.conn.execute(
            "SELECT rule_id FROM rule_service_refs WHERE ref_kind = 'service_object' AND ref_id = ?",
            (sobj_id,),
        )
    }
    for row in plane_db.conn.execute(
        "SELECT x.rule_id AS rule_id FROM rule_service_refs x "
        "JOIN service_group_members m ON m.group_id = x.ref_id "
        "WHERE x.ref_kind = 'service_group' AND m.service_object_id = ?",
        (sobj_id,),
    ):
        rule_ids.add(row["rule_id"])
    for rid in sorted(rule_ids):
        rematerialize_rule_services(plane_db, rid)


def rematerialize_dependent_rules_for_service_group(plane_db, grp_id: str) -> None:
    for row in plane_db.conn.execute(
        "SELECT rule_id FROM rule_service_refs WHERE ref_kind = 'service_group' AND ref_id = ?",
        (grp_id,),
    ):
        rematerialize_rule_services(plane_db, row["rule_id"])


def rule_matches_service(plane_db, rule_id: str, protocol: str, port: int) -> bool:
    """Match protocol/port against live Service Object/Group defs via rule_service_refs.

    Falls back to materialized rule_services only when a rule has no semantic refs
    (legacy / incomplete rows).
    """
    proto = str(protocol).lower()
    if proto in ("http", "https"):
        proto = "tcp"
    wanted = (proto, int(port))
    refs = list(
        plane_db.conn.execute(
            "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ?", (rule_id,)
        )
    )
    if refs:
        for ref in refs:
            if ref["ref_kind"] == "service_object":
                sobj = plane_db.conn.execute(
                    "SELECT type, port FROM service_objects WHERE id = ?", (ref["ref_id"],)
                ).fetchone()
                if sobj and (_service_object_wire_protocol(sobj), int(sobj["port"])) == wanted:
                    return True
            elif ref["ref_kind"] == "service_group":
                for member in plane_db.conn.execute(
                    "SELECT s.type AS type, s.port AS port FROM service_group_members m "
                    "JOIN service_objects s ON s.id = m.service_object_id WHERE m.group_id = ?",
                    (ref["ref_id"],),
                ):
                    if (_service_object_wire_protocol(member), int(member["port"])) == wanted:
                        return True
        return False
    for s in plane_db.conn.execute(
        "SELECT protocol, port FROM rule_services WHERE rule_id = ?", (rule_id,)
    ):
        if (s["protocol"], int(s["port"])) == wanted:
            return True
    return False


def managed_request_reference_versions(plane, client_id: str, desired: dict) -> dict:
    """Capture only the identities/versions relevant to a queued set, not global revision."""
    from drlink_references import capture_references

    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
    target = resolve_authoritative_remote_target(
        plane, destination=desired["destination"], owner_client_id=client_id,
        service_name=desired["service"])
    service = target["service_object"]
    typed = [("service_object", service["id"])]
    bound = target.get("destination_client_id")
    if bound and bound != client_id:
        typed.append(("managed_host", bound))
    elif not bound:
        obj = plane.require_object(desired["destination"])
        typed.append(("network_object", obj["id"]))
    captured = capture_references(plane.conn, typed)
    aliases = {"service_object": "service", "managed_host": "client",
               "network_object": "object"}
    return {aliases[item["kind"]]: {"id": item["id"], "version": item["row_version"]}
            for item in captured}


def pending_remote_service_references(plane, kind: str, entity_id: str, name: str) -> list[dict]:
    """One pending-request reference inventory for Service, Network and Managed Host objects.

    New rows are bound to immutable IDs. Legacy rows retain the name-based fallback;
    they cannot prove a previous binding after an untracked rename.
    """
    refs = []
    for pending in plane.conn.execute(
        "SELECT client_id,name,desired_json,ref_versions FROM managed_remote_service_requests "
        "WHERE status='PENDING' AND operation='set'"
    ):
        desired = json.loads(pending["desired_json"])
        stored = json.loads(pending["ref_versions"]) if pending["ref_versions"] else None
        if stored is not None:
            match = stored.get(kind, {}).get("id") == entity_id
        else:
            field = "service" if kind == "service" else "destination"
            match = str(desired.get(field) or "").casefold() == name.casefold()
            if kind == "client" and pending["client_id"] == entity_id:
                match = False
        if match:
            refs.append({"kind": "remote-service-request", "name": pending["name"],
                         "section": "Remote Services",
                         "display": "Pending Remote Service request: %s / %s" % (pending["client_id"], pending["name"])})
    return refs


def service_object_references(plane_db, name: str) -> list[dict]:
    obj = get_service_object(plane_db, name)
    if not obj:
        return []
    refs = []
    for row in plane_db.conn.execute(
        "SELECT r.plane, r.name FROM rule_service_refs x "
        "JOIN policy_rules r ON r.id = x.rule_id WHERE x.ref_kind = 'service_object' AND x.ref_id = ?",
        (obj["id"],),
    ):
        family = "Remote Access" if row["plane"] == "remote" else "Internet Access"
        refs.append(
            {
                "kind": "policy",
                "plane": row["plane"],
                "name": row["name"],
                "section": family,
                "display": "%s: %s" % (family, row["name"]),
            }
        )
    for g in plane_db.conn.execute(
        "SELECT g.name FROM service_group_members m JOIN service_groups g ON g.id = m.group_id "
        "WHERE m.service_object_id = ?",
        (obj["id"],),
    ):
        refs.append(
            {
                "kind": "service-group",
                "name": g["name"],
                "section": "Service Groups",
                "display": "Service Group: %s" % g["name"],
            }
        )
    for meta in plane_db.conn.execute(
        "SELECT s.name, c.label, c.hostname FROM remote_service_meta m "
        "JOIN published_services s ON s.id = m.service_id "
        "JOIN clients c ON c.id = s.client_id WHERE m.service_object_id = ?",
        (obj["id"],),
    ):
        host = meta["label"] or meta["hostname"] or "agent"
        refs.append(
            {
                "kind": "remote-service",
                "name": meta["name"],
                "section": "Remote Services",
                "display": "%s / %s" % (host, meta["name"]),
            }
        )
    refs.extend(pending_remote_service_references(plane_db, "service", obj["id"], obj["name"]))
    for local in plane_db.conn.execute(
        "SELECT name FROM agent_remote_services WHERE service_object = ? COLLATE NOCASE",
        (name,),
    ):
        refs.append(
            {
                "kind": "remote-service",
                "name": local["name"],
                "section": "Remote Services",
                "display": "Remote Service: %s" % local["name"],
            }
        )
    return refs


def network_group_references(plane_db, name: str) -> list[dict]:
    grp = plane_db.get_object_group(name)
    if not grp:
        return []
    refs = []
    for table, _field in (("rule_sources", "source"), ("rule_destinations", "destination")):
        for row in plane_db.conn.execute(
            "SELECT r.plane, r.name FROM %s s JOIN policy_rules r ON r.id = s.rule_id "
            "WHERE s.ref_kind = 'group' AND s.ref_id = ?" % table,
            (grp["id"],),
        ):
            family = "Remote Access" if row["plane"] == "remote" else "Internet Access"
            refs.append(
                {
                    "kind": "policy",
                    "plane": row["plane"],
                    "name": row["name"],
                    "section": family,
                    "display": "%s: %s" % (family, row["name"]),
                }
            )
    for row in plane_db.conn.execute(
        "SELECT g.name FROM object_group_members m JOIN object_groups g ON g.id = m.group_id "
        "WHERE m.member_kind = 'group' AND m.member_id = ?",
        (grp["id"],),
    ):
        refs.append(
            {
                "kind": "network-group",
                "name": row["name"],
                "section": "Network Groups",
                "display": "Network Group: %s" % row["name"],
            }
        )
    return refs


def service_group_references(plane_db, name: str) -> list[dict]:
    grp = get_service_group(plane_db, name)
    if not grp:
        return []
    refs = []
    for row in plane_db.conn.execute(
        "SELECT r.plane, r.name FROM rule_service_refs x "
        "JOIN policy_rules r ON r.id = x.rule_id WHERE x.ref_kind = 'service_group' AND x.ref_id = ?",
        (grp["id"],),
    ):
        family = "Remote Access" if row["plane"] == "remote" else "Internet Access"
        refs.append(
            {
                "kind": "policy",
                "plane": row["plane"],
                "name": row["name"],
                "section": family,
                "display": "%s: %s" % (family, row["name"]),
            }
        )
    return refs


def format_references_view(refs: list[dict]) -> str:
    """Render dependency references for show … references subviews."""
    if not refs:
        return "References:\n  None\n"
    order = (
        "Remote Access",
        "Internet Access",
        "AI Access",
        "Network Groups",
        "Service Groups",
        "Remote Services",
        "Fixed TCP",
    )
    buckets: dict[str, list[str]] = {k: [] for k in order}
    other: list[str] = []
    seen: set[tuple[str, str]] = set()
    for ref in refs:
        section = str(ref.get("section") or "").strip()
        if not section:
            kind = str(ref.get("kind") or "")
            plane = str(ref.get("plane") or "")
            if kind == "policy" or plane in ("remote", "internet"):
                section = "Remote Access" if plane == "remote" else "Internet Access"
            elif kind in ("object-group", "network-group"):
                section = "Network Groups"
            elif kind == "service-group":
                section = "Service Groups"
            elif kind == "ai-access":
                section = "AI Access"
            elif kind == "fixed-tcp":
                section = "Fixed TCP"
            elif kind == "remote-service":
                section = "Remote Services"
            else:
                section = "Other"
        # Many hosts have a service of the same name: the display names the host as well.
        first, second = ("display", "name") if section == "Remote Services" else ("name", "display")
        label = str(ref.get(first) or ref.get(second) or "").strip()
        if ":" in label and label.split(":", 1)[0].strip() in (
            "Remote Access",
            "Internet Access",
            "Service Group",
            "Network Group",
            "Remote Service",
        ):
            label = label.split(":", 1)[1].strip()
        if label.lower().startswith("remote-access ") or label.lower().startswith("internet-access "):
            label = label.split(" ", 1)[1].strip()
        if label.lower().startswith("object-group "):
            label = label.split(" ", 1)[1].strip()
            section = "Network Groups"
        if label.lower().startswith("ai-access "):
            label = label.split(" ", 1)[1].strip()
            section = "AI Access"
        if label.lower().startswith("fixed-tcp "):
            label = label.split(" ", 1)[1].strip()
            section = "Fixed TCP"
        key = (section, label.lower())
        if not label or key in seen:
            continue
        seen.add(key)
        if section in buckets:
            buckets[section].append(label)
        else:
            other.append(label)
    lines = ["References:"]
    for section in order:
        items = buckets.get(section) or []
        if not items:
            continue
        lines.append("%s:" % section)
        for item in items:
            lines.append("  %s" % item)
    if other:
        lines.append("Other:")
        for item in other:
            lines.append("  %s" % item)
    return "\n".join(lines) + "\n"


def unset_service_object(plane_db, name: str, *, confirm: Optional[bool] = None) -> dict:
    name = validate_public_name(name, "Service Object name")
    obj = get_service_object(plane_db, name)
    if not obj:
        raise ControlPlaneError(cli_error("Service Object '%s' was not found." % name))
    refs = service_object_references(plane_db, name)
    if refs:
        raise ControlPlaneError(
            "ERROR:\nService Object '%s' is still referenced.\n\nReferences:\n%s\n\nNo changes were applied."
            % (name, "\n".join("  %s" % r["display"] for r in refs))
        )

    def write():
        # A signed Agent publication may have committed after the public delete
        # preflight and TTY confirmation. Revalidate inside BEGIN IMMEDIATE to
        # prevent deleting a Service Object that now has live references.
        current = get_service_object(plane_db, name)
        if not current or current["id"] != obj["id"]:
            raise ControlPlaneError(
                "Service Object changed while you were deleting it.\n"
                "No changes were applied. Review current state and retry."
            )
        committed_refs = service_object_references(plane_db, name)
        if committed_refs:
            raise ControlPlaneError(
                "ERROR:\nService Object '%s' is still referenced.\n\nReferences:\n%s\n\nNo changes were applied."
                % (name, "\n".join("  %s" % r["display"] for r in committed_refs))
            )
        from drlink_references import assert_unreferenced
        assert_unreferenced(plane_db.conn, "service_object", obj["id"])
        plane_db.conn.execute("DELETE FROM service_objects WHERE id = ?", (obj["id"],))
        return {"entity": {"type": "service-object", "id": obj["id"], "name": name}, "operation": "delete"}

    return plane_db._mutate(
        "unset service-object %s" % name,
        "delete service object",
        write,
        expected=_reviewed_row("service_objects", obj),
        impact={
            "kind": "destructive-delete",
            "resource": "Service Object",
            "name": name,
            "warning": "This permanently deletes the Service Object.",
            "requires_confirmation": True,
        },
        confirm=confirm,
    )


def set_service_group(
    plane_db,
    name: str,
    *,
    members: Optional[list[str]] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    create_only: bool = False,
) -> dict:
    name = validate_public_name(name, "Service Group name")
    if create_only:
        _refuse_existing(plane_db, "service-group", name)
    if not (oneshot or members is not None):
        raise ControlPlaneError("Interactive Service Group wizard requires a TTY session")
    if members is None:
        raise ControlPlaneError(cli_error("Service Group is incomplete.", expected="  members"))
    _refuse_empty_list(plane_db, "service-group", name, "members", members)

    existing_pre = get_service_group(plane_db, name)
    impact = referenced_selector_mutation_security_impact(
        plane_db, kind="service-group", name=name, members=list(members)
    )
    if existing_pre is not None:
        current_members = [
            r["name"]
            for r in plane_db.conn.execute(
                "SELECT s.name FROM service_group_members m "
                "JOIN service_objects s ON s.id = m.service_object_id "
                "WHERE m.group_id = ?",
                (existing_pre["id"],),
            )
        ]
        if _member_sets_equal(current_members, list(members)):
            return {"operation": "noop", "name": name}

    def write():
        existing = get_service_group(plane_db, name)
        _refuse_concurrent_creation(existing, existing_pre)
        now = utc_now_iso()
        if existing:
            gid = existing["id"]
            plane_db.conn.execute("DELETE FROM service_group_members WHERE group_id = ?", (gid,))
            plane_db.conn.execute(
                "UPDATE service_groups SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (now, gid),
            )
            op = "update"
        else:
            assert_service_public_name_available(plane_db, name, creating="group")
            gid = _new_id("sgrp")
            plane_db.conn.execute(
                "INSERT INTO service_groups(id, name, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, '', 1, ?, ?)",
                (gid, name, now, now),
            )
            op = "create"
        for mem in members:
            sobj = get_service_object(plane_db, mem)
            if not sobj:
                raise ControlPlaneError(
                    cli_error("Required Service Object '%s' does not exist." % mem)
                )
            plane_db.conn.execute(
                "INSERT OR IGNORE INTO service_group_members(group_id, service_object_id) VALUES (?, ?)",
                (gid, sobj["id"]),
            )
        has_udp, udp_name = service_ref_has_udp(plane_db, name)
        used_by = plane_db.conn.execute(
            "SELECT r.name, r.plane FROM rule_service_refs x JOIN policy_rules r ON r.id = x.rule_id "
            "WHERE x.ref_kind = 'service_group' AND x.ref_id = ? ORDER BY r.name", (gid,)).fetchone()
        if has_udp and used_by is not None:
            raise ControlPlaneError(cli_error(
                "Service Group '%s' cannot contain the UDP Service Object '%s': %s Access Rule '%s' uses this group, "
                "and only TCP can be selected there."
                % (name, udp_name, "Remote" if used_by["plane"] == "remote" else "Internet", used_by["name"])))
        # Membership edits must refresh materialized policy services for referencing rules.
        rematerialize_dependent_rules_for_service_group(plane_db, gid)
        return {"entity": {"type": "service-group", "id": gid, "name": name}, "operation": op}

    return plane_db._mutate(
        "set service-group %s" % name,
        "set service group",
        write,
        impact=impact,
        expected=_reviewed_row("service_groups", existing_pre),
        confirm=confirm,
    )


def unset_service_group(plane_db, name: str, *, confirm: Optional[bool] = None) -> dict:
    name = validate_public_name(name, "Service Group name")
    grp = get_service_group(plane_db, name)
    if not grp:
        raise ControlPlaneError(cli_error("Service Group '%s' was not found." % name))
    refs = service_group_references(plane_db, name)
    if refs:
        raise ControlPlaneError(
            "ERROR:\nService Group '%s' is still referenced.\n\nReferences:\n%s\n\n"
            "No changes were applied."
            % (name, "\n".join("  %s" % r["display"] for r in refs))
        )

    def write():
        from drlink_references import assert_unreferenced
        assert_unreferenced(plane_db.conn, "service_group", grp["id"])
        plane_db.conn.execute("DELETE FROM service_group_members WHERE group_id = ?", (grp["id"],))
        plane_db.conn.execute("DELETE FROM service_groups WHERE id = ?", (grp["id"],))
        return {"entity": {"type": "service-group", "id": grp["id"], "name": name}, "operation": "delete"}

    return plane_db._mutate(
        "unset service-group %s" % name,
        "delete service group",
        write,
        expected=_reviewed_row("service_groups", grp),
        impact={
            "kind": "destructive-delete",
            "resource": "Service Group",
            "name": name,
            "warning": "This permanently deletes the Service Group.",
            "requires_confirmation": True,
        },
        confirm=confirm,
    )


def expand_service_ref(plane_db, token: str) -> list[sqlite3.Row]:
    kind, ref = resolve_service_ref(plane_db, token)
    if kind == "service_object":
        return [ref]
    return [
        r
        for r in plane_db.conn.execute(
            "SELECT s.* FROM service_group_members m JOIN service_objects s ON s.id = m.service_object_id "
            "WHERE m.group_id = ? ORDER BY s.name COLLATE NOCASE",
            (ref["id"],),
        )
    ]


def service_ref_has_udp(plane_db, token: str) -> tuple[bool, str]:
    for sobj in expand_service_ref(plane_db, token):
        if sobj["type"] == "udp":
            return True, sobj["name"]
    return False, ""


# ---------------------------------------------------------------------------
# Permission objects / groups
# ---------------------------------------------------------------------------


def get_permission_object(plane_db, name: str):
    return plane_db.conn.execute(
        "SELECT * FROM permission_objects WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()


def get_permission_group(plane_db, name: str):
    return plane_db.conn.execute(
        "SELECT * FROM permission_groups WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()


def permission_object_references(plane_db, name: str) -> list[dict]:
    """AI Access rules and Permission Groups that still reference this object."""
    obj = get_permission_object(plane_db, name)
    if not obj:
        return []
    refs: list[dict] = []
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules WHERE permission_ref_kind = 'permission_object' "
        "AND permission_ref_id = ? ORDER BY name COLLATE NOCASE",
        (obj["id"],),
    ):
        refs.append(
            {
                "kind": "ai-access",
                "name": row["name"],
                "display": "ai-access %s" % row["name"],
            }
        )
    for row in plane_db.conn.execute(
        "SELECT g.name AS name FROM permission_groups g "
        "JOIN permission_group_members m ON m.group_id = g.id "
        "WHERE m.permission_object_id = ? ORDER BY g.name COLLATE NOCASE",
        (obj["id"],),
    ):
        refs.append(
            {
                "kind": "permission-group",
                "name": row["name"],
                "display": "permission-group %s" % row["name"],
            }
        )
    return refs


def permission_group_references(plane_db, name: str) -> list[dict]:
    """AI Access rules that still reference this Permission Group."""
    grp = get_permission_group(plane_db, name)
    if not grp:
        return []
    refs: list[dict] = []
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules WHERE permission_ref_kind = 'permission_group' "
        "AND permission_ref_id = ? ORDER BY name COLLATE NOCASE",
        (grp["id"],),
    ):
        refs.append(
            {
                "kind": "ai-access",
                "name": row["name"],
                "display": "ai-access %s" % row["name"],
            }
        )
    return refs


def ai_identity_references(plane_db, name: str) -> list[dict]:
    """v2.4 AI Access rules and legacy AI Access rules referencing this identity."""
    principal = plane_db.get_principal(name)
    if principal is None:
        return []
    refs: list[dict] = []
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_policy_rules WHERE source_identity_id = ? ORDER BY name COLLATE NOCASE",
        (principal["id"],),
    ):
        refs.append(
            {
                "kind": "ai-access",
                "name": row["name"],
                "display": "ai-access %s" % row["name"],
            }
        )
    for row in plane_db.conn.execute(
        "SELECT name FROM ai_access_rules WHERE principal_id = ? ORDER BY name COLLATE NOCASE",
        (principal["id"],),
    ):
        refs.append(
            {
                "kind": "ai-access",
                "name": row["name"],
                "display": "ai-access %s" % row["name"],
            }
        )
    return refs


def _permission_delete_recovery(refs: list[dict]) -> str:
    """Guide protected deletion through existing public inspection/edit commands."""
    lines = ["Next actions (review access impact before changing dependencies):"]
    for ref in refs:
        if ref["kind"] == "ai-access":
            lines.extend([
                "  Inspect: show ai-access %s" % ref["name"],
                "  Review a replacement permission: set ai-access %s" % ref["name"],
                "  Or explicitly remove the Rule: unset ai-access %s" % ref["name"],
            ])
        elif ref["kind"] == "permission-group":
            lines.extend([
                "  Inspect membership: show permission-group %s" % ref["name"],
                "  Review membership without this Object: set permission-group %s" % ref["name"],
            ])
    lines.extend([
        "Disabling a Rule does not remove its reference.",
        "Follow the required confirmations for any dependency changes.",
        "Retry deletion only after every reference is removed.",
    ])
    return "\n".join(lines)


def unset_permission_object(plane_db, name: str, *, confirm: Optional[bool] = None) -> dict:
    name = validate_public_name(name, "Permission Object name")
    obj = get_permission_object(plane_db, name)
    if not obj:
        raise ControlPlaneError(cli_error("Permission Object '%s' was not found." % name))
    refs = permission_object_references(plane_db, name)
    if refs:
        raise ControlPlaneError(
            "ERROR:\nPermission Object '%s' is still referenced.\n\nReferences:\n%s\n\n"
            "No changes were applied.\n\n%s"
            % (name, "\n".join("  %s" % r["display"] for r in refs), _permission_delete_recovery(refs))
        )

    def write():
        from drlink_references import assert_unreferenced
        assert_unreferenced(plane_db.conn, "permission_object", obj["id"])
        plane_db.conn.execute(
            "DELETE FROM permission_object_members WHERE permission_object_id = ?", (obj["id"],)
        )
        plane_db.conn.execute("DELETE FROM permission_objects WHERE id = ?", (obj["id"],))
        return {"entity": {"type": "permission-object", "id": obj["id"], "name": name}, "operation": "delete"}

    return plane_db._mutate(
        "unset permission-object %s" % name,
        "delete permission object",
        write,
        expected=_reviewed_row("permission_objects", obj),
        impact={
            "kind": "destructive-delete",
            "resource": "Permission Object",
            "name": name,
            "warning": "This permanently deletes the Permission Object.",
            "requires_confirmation": True,
        },
        confirm=confirm,
    )


def unset_permission_group(plane_db, name: str, *, confirm: Optional[bool] = None) -> dict:
    name = validate_public_name(name, "Permission Group name")
    grp = get_permission_group(plane_db, name)
    if not grp:
        raise ControlPlaneError(cli_error("Permission Group '%s' was not found." % name))
    refs = permission_group_references(plane_db, name)
    if refs:
        raise ControlPlaneError(
            "ERROR:\nPermission Group '%s' is still referenced.\n\nReferences:\n%s\n\n"
            "No changes were applied.\n\n%s"
            % (name, "\n".join("  %s" % r["display"] for r in refs), _permission_delete_recovery(refs))
        )

    def write():
        from drlink_references import assert_unreferenced
        assert_unreferenced(plane_db.conn, "permission_group", grp["id"])
        plane_db.conn.execute("DELETE FROM permission_group_members WHERE group_id = ?", (grp["id"],))
        plane_db.conn.execute("DELETE FROM permission_groups WHERE id = ?", (grp["id"],))
        return {"entity": {"type": "permission-group", "id": grp["id"], "name": name}, "operation": "delete"}

    return plane_db._mutate(
        "unset permission-group %s" % name,
        "delete permission group",
        write,
        expected=_reviewed_row("permission_groups", grp),
        impact={
            "kind": "destructive-delete",
            "resource": "Permission Group",
            "name": name,
            "warning": "This permanently deletes the Permission Group.",
            "requires_confirmation": True,
        },
        confirm=confirm,
    )


def set_permission_object(
    plane_db,
    name: str,
    *,
    permissions: Optional[list[str]] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    create_only: bool = False,
) -> dict:
    name = validate_public_name(name, "Permission Object name")
    if create_only:
        _refuse_existing(plane_db, "permission-object", name)
    if not (oneshot or permissions is not None):
        raise ControlPlaneError("Interactive Permission Object wizard requires a TTY session")
    if permissions is None:
        raise ControlPlaneError(cli_error("Permission Object is incomplete.", expected="  permissions"))
    _refuse_empty_list(plane_db, "permission-object", name, "permissions", permissions)
    cleaned = []
    for p in permissions:
        perm = str(p).strip().lower()
        if perm not in PERMISSIONS:
            raise ControlPlaneError("Unknown permission: %s" % p)
        cleaned.append(perm)
    _refuse_misleading_permission_name(name, "Permission Object", set(cleaned))

    existing_pre = get_permission_object(plane_db, name)
    impact = referenced_selector_mutation_security_impact(
        plane_db, kind="permission-object", name=name, permissions=cleaned
    )
    if existing_pre is not None:
        current_perms = [
            r["permission"]
            for r in plane_db.conn.execute(
                "SELECT permission FROM permission_object_members "
                "WHERE permission_object_id = ?",
                (existing_pre["id"],),
            )
        ]
        if _member_sets_equal(current_perms, cleaned):
            return {"operation": "noop", "name": name}

    def write():
        existing = get_permission_object(plane_db, name)
        _refuse_concurrent_creation(existing, existing_pre)
        now = utc_now_iso()
        if existing:
            pid = existing["id"]
            plane_db.conn.execute(
                "DELETE FROM permission_object_members WHERE permission_object_id = ?", (pid,)
            )
            plane_db.conn.execute(
                "UPDATE permission_objects SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (now, pid),
            )
            op = "update"
        else:
            assert_permission_public_name_available(plane_db, name, creating="object")
            pid = _new_id("perm")
            plane_db.conn.execute(
                "INSERT INTO permission_objects(id, name, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, '', 1, ?, ?)",
                (pid, name, now, now),
            )
            op = "create"
        for perm in cleaned:
            plane_db.conn.execute(
                "INSERT OR IGNORE INTO permission_object_members(permission_object_id, permission) VALUES (?, ?)",
                (pid, perm),
            )
        return {"entity": {"type": "permission-object", "id": pid, "name": name}, "operation": op}

    return plane_db._mutate(
        "set permission-object %s" % name,
        "set permission object",
        write,
        impact=impact,
        expected=_reviewed_row("permission_objects", existing_pre),
        confirm=confirm,
    )


def set_permission_group(
    plane_db,
    name: str,
    *,
    members: Optional[list[str]] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    create_only: bool = False,
) -> dict:
    name = validate_public_name(name, "Permission Group name")
    if create_only:
        _refuse_existing(plane_db, "permission-group", name)
    if members is None:
        raise ControlPlaneError(cli_error("Permission Group is incomplete.", expected="  members"))
    _refuse_empty_list(plane_db, "permission-group", name, "members", members)
    _refuse_misleading_permission_name(name, "Permission Group", set())

    existing_pre = get_permission_group(plane_db, name)
    impact = referenced_selector_mutation_security_impact(
        plane_db, kind="permission-group", name=name, members=list(members)
    )
    if existing_pre is not None:
        current_members = [
            r["name"]
            for r in plane_db.conn.execute(
                "SELECT p.name FROM permission_group_members m "
                "JOIN permission_objects p ON p.id = m.permission_object_id "
                "WHERE m.group_id = ?",
                (existing_pre["id"],),
            )
        ]
        if _member_sets_equal(current_members, list(members)):
            return {"operation": "noop", "name": name}

    def write():
        existing = get_permission_group(plane_db, name)
        _refuse_concurrent_creation(existing, existing_pre)
        now = utc_now_iso()
        if existing:
            gid = existing["id"]
            plane_db.conn.execute("DELETE FROM permission_group_members WHERE group_id = ?", (gid,))
            op = "update"
        else:
            assert_permission_public_name_available(plane_db, name, creating="group")
            gid = _new_id("pgrp")
            plane_db.conn.execute(
                "INSERT INTO permission_groups(id, name, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, '', 1, ?, ?)",
                (gid, name, now, now),
            )
            op = "create"
        for mem in members:
            pobj = get_permission_object(plane_db, mem)
            if not pobj:
                raise ControlPlaneError(
                    cli_error("Required Permission Object '%s' does not exist." % mem)
                )
            plane_db.conn.execute(
                "INSERT OR IGNORE INTO permission_group_members(group_id, permission_object_id) VALUES (?, ?)",
                (gid, pobj["id"]),
            )
        plane_db.conn.execute(
            "UPDATE permission_groups SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), gid),
        ) if existing else None
        return {"entity": {"type": "permission-group", "id": gid, "name": name}, "operation": op}

    return plane_db._mutate(
        "set permission-group %s" % name,
        "set permission group",
        write,
        impact=impact,
        expected=_reviewed_row("permission_groups", existing_pre),
        confirm=confirm,
    )


def expand_permissions(plane_db, token: str) -> set[str]:
    kind, ref = resolve_permission_ref(plane_db, token)
    if kind == "permission_object":
        return {
            r["permission"]
            for r in plane_db.conn.execute(
                "SELECT permission FROM permission_object_members "
                "WHERE permission_object_id = ? ORDER BY permission COLLATE NOCASE",
                (ref["id"],),
            )
        }
    out: set[str] = set()
    for mid in plane_db.conn.execute(
        "SELECT permission_object_id FROM permission_group_members "
        "WHERE group_id = ? ORDER BY permission_object_id",
        (ref["id"],),
    ):
        for r in plane_db.conn.execute(
            "SELECT permission FROM permission_object_members "
            "WHERE permission_object_id = ? ORDER BY permission COLLATE NOCASE",
            (mid["permission_object_id"],),
        ):
            out.add(r["permission"])
    return out


def asked_permissions(plane_db, token: str) -> set[str]:
    """The base permissions a question is about. A base permission means itself, whatever an Object of that name holds."""
    text = str(token or "").strip()
    if text.lower() in PERMISSIONS:
        return {text.lower()}
    if get_permission_object(plane_db, text) or get_permission_group(plane_db, text):
        return expand_permissions(plane_db, text)
    return {text.lower()}


def _refuse_misleading_permission_name(name: str, kind: str, permissions: set[str]) -> None:
    if name.lower() in PERMISSIONS and permissions != {name.lower()}:
        raise ControlPlaneError(cli_error(
            "'%s' is the name of a permission. A %s of that name would have to hold exactly that permission." % (name, kind),
            next_step="Choose another name"))


def shadowed_network_names(plane_db) -> list[str]:
    """Network Objects and Groups of an earlier release that no Remote Service can use as its destination."""
    return [row[0] for table in ("objects", "object_groups") for row in plane_db.conn.execute(
        "SELECT name FROM %s ORDER BY name" % table) if str(row[0]).lower() in THIS_HOST_NAMES]


def misleading_permission_names(plane_db) -> list[str]:
    """Permission Objects and Groups from earlier versions that carry the name of a permission and hold something else."""
    return sorted({row["name"] for table in ("permission_objects", "permission_groups")
                   for row in plane_db.conn.execute("SELECT name FROM %s" % table)
                   if row["name"].lower() in PERMISSIONS
                   and expand_permissions(plane_db, row["name"]) != {row["name"].lower()}})


def expand_permissions_ordered(plane_db, token: str) -> list[str]:
    """Deterministic atomic permission list for public policy-test expansion."""
    return sorted(expand_permissions(plane_db, token), key=lambda p: str(p).lower())


# ---------------------------------------------------------------------------
# Access rules (remote / internet)
# ---------------------------------------------------------------------------


def _resolve_network_selector(plane_db, token: str, *, plane: str, field: str):
    kind, ref = plane_db.resolve_ref(token)
    if kind == "object":
        if not plane_db.object_type_valid_for(ref, plane, field):
            if plane == "internet" and field == "destination" and ref["type"] == "managed_endpoint":
                raise ControlPlaneError(
                    "ERROR:\nManaged Host '%s' cannot be used as an Internet Access destination.\n\n"
                    "Use an IP, CIDR, or FQDN Network Object as the destination.\n\n"
                    "No changes were applied." % ref["name"]
                )
            if plane == "internet" and field == "destination" and ref["type"] in ("host", "network"):
                raise ControlPlaneError(cli_error(
                    "Network Object '%s' is not a public Internet Access destination." % ref["name"],
                    expected="A public IP/CIDR or FQDN Network Object.",
                    next_step="Run: show network-object %s" % ref["name"]))
            raise ControlPlaneError(
                cli_error(
                    "Object type is not valid for %s Access %s."
                    % ("Remote" if plane == "remote" else "Internet", field.title())
                )
            )
        return kind, ref
    ok, bad = plane_db.group_valid_for(ref, plane, field)
    if not ok:
        if plane == "internet" and field == "destination":
            member = plane_db.get_object(bad)
            if member is not None and member["type"] == "managed_endpoint":
                raise ControlPlaneError(
                    "ERROR:\nNetwork Group '%s' contains Managed Host '%s'.\n\n"
                    "Managed Hosts are valid Internet Access sources,\n"
                    "but cannot be used as Internet Access destinations.\n\n"
                    "No changes were applied." % (ref["name"], bad)
                )
            if member is not None and member["type"] in ("host", "network"):
                kind_label = "IP" if member["type"] == "host" else "CIDR"
                raise ControlPlaneError(
                    "ERROR:\nNetwork Group '%s' contains non-public %s Network Object '%s'.\n\n"
                    "Internet Access destinations require public IP or CIDR Network Objects,\n"
                    "or FQDN Network Objects. Inspect the listed member and choose a public destination.\n\n"
                    "No changes were applied." % (ref["name"], kind_label, bad)
                )
        raise ControlPlaneError(
            cli_error(
                "Network Group is not valid for %s Access %s (invalid member: %s)."
                % ("Remote" if plane == "remote" else "Internet", field.title(), bad)
            )
        )
    return kind, ref


def _validate_rule_expiry_request(plane_db, plane: str, token: str, *, mode, action, allow_past: bool = False) -> None:
    """Fail closed before any write: bad token, BLACKLIST policy or deny Rule."""
    import drlink_rule_expiry

    try:
        expires_at = drlink_rule_expiry.parse_expires(token, allow_past=allow_past)
    except ValueError as exc:
        raise ControlPlaneError("%s\n\nNo changes were applied." % exc) from None
    if expires_at is None:
        return  # 'never' only clears; always allowed
    effective = str(mode or get_access_policy(plane_db, plane).get("mode") or "").lower()
    if effective == "blacklist":
        raise ControlPlaneError(
            "Only a WHITELIST allow Rule can expire; a BLACKLIST Rule cannot.\n\nNo changes were applied."
        )
    if action is not None and str(action).lower() == "deny":
        raise ControlPlaneError("Only an allow Rule can expire.\n\nNo changes were applied.")


def _expiry_audit_note(expires_at: Optional[str]) -> str:
    """Audit text for a committed expiry change: the stored UTC absolute time (or never)."""
    return "expires_at=%s" % (expires_at or "never")


def _apply_rule_expiry(plane_db, table: str, rule_id: str, token: str, *, allow_past: bool = False) -> Optional[str]:
    """Resolve the relative duration once, inside the committed mutation, to UTC absolute."""
    import drlink_rule_expiry

    expires_at = drlink_rule_expiry.parse_expires(token, allow_past=allow_past)
    with plane_db.batch():
        row = plane_db.conn.execute("SELECT * FROM %s WHERE id = ?" % table, (rule_id,)).fetchone()
        plane = "ai-access" if table == "ai_policy_rules" else "%s-access" % row["plane"]
        # An instant that already passed on this Server stays passed, also for a Rule that is imported,
        # rolled back or made again under the same name while the clock is behind.
        lapsed = expires_at is not None and (
            row["expiry_lapsed_for"] == expires_at or plane_db.conn.execute(
                "SELECT 1 FROM rule_expiry_observed WHERE plane = ? AND rule_name = ? COLLATE NOCASE "
                "AND expires_at = ?", (plane, row["name"], expires_at)).fetchone() is not None)
        if lapsed and not allow_past:
            raise ControlPlaneError(
                "The time %s has already passed on this Server, so it does not renew the Rule. "
                "Give a later time.\n\nNo changes were applied." % expires_at)
        plane_db.conn.execute(
            "UPDATE %s SET expires_at = ?, expiry_lapsed_for = ?, row_version = row_version + 1 WHERE id = ?" % table,
            (expires_at, expires_at if lapsed else None, rule_id),
        )
    return expires_at


def set_access_rule(
    plane_db,
    family: str,
    name: str,
    *,
    mode: Optional[str] = None,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    service: Optional[str] = None,
    enabled: Optional[bool] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    expires: Optional[str] = None,
    expires_restore: bool = False,
    create_only: bool = False,
) -> dict:
    plane = _plane_key(family)
    name = validate_public_name(name, "Rule name")
    if create_only:
        _refuse_existing(plane_db, "%s-access" % plane, name)
    existing = plane_db._get_rule(plane, name)
    if expires is not None:
        _validate_rule_expiry_request(
            plane_db, plane, expires, mode=mode,
            action=(existing["action"] if existing is not None else None),
            allow_past=expires_restore,
        )
    if oneshot and existing is None:
        missing = []
        if source is None:
            missing.append("source")
        if destination is None:
            missing.append("destination")
        if service is None:
            missing.append("service")
        if enabled is None:
            missing.append("enabled|disabled")
        pol = get_access_policy(plane_db, plane)
        if pol["mode"] is None and mode is None:
            missing.append("mode whitelist" if plane == "internet" else "mode blacklist|whitelist")
        if missing:
            raise ControlPlaneError(
                "ERROR:\n%s Access rule is incomplete.\n\nMissing:\n%s\n\nNo changes were applied."
                % (
                    "Remote" if plane == "remote" else "Internet",
                    "\n".join("  %s" % m for m in missing),
                )
            )
    # Validate dependencies before mutation for create
    if source is not None:
        try:
            plane_db.resolve_ref(source)
        except ControlPlaneError as exc:
            if "ambiguous" in str(exc).lower():
                raise
            raise ControlPlaneError(
                "ERROR:\nRequired Network Object '%s' does not exist.\n\n"
                "No changes were applied.\n\n"
                "Create the required Network Object first,\n"
                "or use a ConfigurationBundle to create the dependencies and Rule together."
                % source
            ) from None
    if destination is not None:
        try:
            plane_db.resolve_ref(destination)
        except ControlPlaneError as exc:
            if "ambiguous" in str(exc).lower():
                raise
            raise ControlPlaneError(
                "ERROR:\nRequired Network Object '%s' does not exist.\n\n"
                "No changes were applied.\n\n"
                "Create the required Network Object first,\n"
                "or use a ConfigurationBundle to create the dependencies and Rule together."
                % destination
            ) from None
    if service is not None:
        try:
            expand_service_ref(plane_db, service)
        except ControlPlaneError as exc:
            msg = str(exc)
            if "ambiguous" in msg.lower():
                raise
            if "was not found" in msg:
                raise ControlPlaneError(
                    "ERROR:\nRequired Service Object '%s' does not exist.\n\n"
                    "No changes were applied.\n\n"
                    "Create the required Service Object first,\n"
                    "or use a ConfigurationBundle to create the dependencies and Rule together."
                    % service
                ) from None
            raise
        if plane == "remote":
            has_udp, udp_name = service_ref_has_udp(plane_db, service)
            if has_udp:
                kind, _ref = resolve_service_ref(plane_db, service)
                if kind == "service_group":
                    raise ControlPlaneError(
                        "ERROR:\nService Group '%s' contains UDP Service Object '%s'.\n\n"
                        "Remote Access supports TCP and Fixed TCP Remote Services only.\n\n"
                        "No changes were applied." % (service, udp_name)
                    )
                raise ControlPlaneError(
                    "ERROR:\nService Object '%s' uses UDP.\n\n"
                    "Remote Access supports TCP and Fixed TCP Remote Services only.\n\n"
                    "No changes were applied." % service
                )
        if plane == "internet":
            has_udp, udp_name = service_ref_has_udp(plane_db, service)
            if has_udp:
                kind, _ref = resolve_service_ref(plane_db, service)
                if kind == "service_group":
                    raise ControlPlaneError(
                        "ERROR:\nService Group '%s' contains UDP Service Object '%s'.\n\n"
                        "Internet Access v2.4 has a TCP/HTTP/HTTPS CONNECT datapath only;\n"
                        "UDP Service Objects cannot be selected.\n\n"
                        "No changes were applied." % (service, udp_name)
                    )
                raise ControlPlaneError(
                    "ERROR:\nService Object '%s' uses UDP.\n\n"
                    "Internet Access v2.4 has a TCP/HTTP/HTTPS CONNECT datapath only;\n"
                    "UDP Service Objects cannot be selected.\n\n"
                    "No changes were applied." % service
                )

    def write():
        ensure_policy_mode(plane_db, plane, mode, oneshot=oneshot and existing is None)
        if existing is None:
            if not oneshot and (source is None or destination is None or service is None or enabled is None):
                raise ControlPlaneError("Interactive rule wizard requires a TTY session")
            rid = _new_id("rul")
            now = utc_now_iso()
            plane_db.conn.execute(
                "INSERT INTO policy_rules(id, plane, name, position, action, enabled, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 'match', ?, '', 1, ?, ?)",
                (rid, plane, name, plane_db._bottom_position(plane), 1 if enabled else 0, now, now),
            )
            rule_id = rid
            op = "create"
        else:
            rule_id = existing["id"]
            if mode is not None:
                ensure_policy_mode(plane_db, plane, mode, oneshot=False)
            if enabled is not None:
                plane_db.conn.execute(
                    "UPDATE policy_rules SET enabled = ?, updated_at = ? WHERE id = ?",
                    (1 if enabled else 0, utc_now_iso(), rule_id),
                )
            # F-011: every update (selector, service, mode or enabled) advances
            # the rule version so concurrent editors are detectable.
            plane_db.conn.execute(
                "UPDATE policy_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (utc_now_iso(), rule_id),
            )
            op = "update"
        expiry_note = None
        if expires is not None:
            expiry_note = _expiry_audit_note(
                _apply_rule_expiry(plane_db, "policy_rules", rule_id, expires, allow_past=expires_restore)
            )
        if source is not None:
            kind, ref = _resolve_network_selector(plane_db, source, plane=plane, field="source")
            plane_db.conn.execute("DELETE FROM rule_sources WHERE rule_id = ?", (rule_id,))
            plane_db.conn.execute(
                "INSERT INTO rule_sources(rule_id, ref_kind, ref_id) VALUES (?, ?, ?)",
                (rule_id, kind, ref["id"]),
            )
            if plane == "remote":
                plane_db.require_provable_remote_sources(rule_id)
        if destination is not None:
            kind, ref = _resolve_network_selector(plane_db, destination, plane=plane, field="destination")
            plane_db.conn.execute("DELETE FROM rule_destinations WHERE rule_id = ?", (rule_id,))
            plane_db.conn.execute(
                "INSERT INTO rule_destinations(rule_id, ref_kind, ref_id) VALUES (?, ?, ?)",
                (rule_id, kind, ref["id"]),
            )
        if service is not None:
            kind, ref = resolve_service_ref(plane_db, service)
            plane_db.conn.execute("DELETE FROM rule_service_refs WHERE rule_id = ?", (rule_id,))
            plane_db.conn.execute("DELETE FROM rule_services WHERE rule_id = ?", (rule_id,))
            if kind == "service_object":
                plane_db.conn.execute(
                    "INSERT INTO rule_service_refs(rule_id, ref_kind, ref_id) VALUES (?, 'service_object', ?)",
                    (rule_id, ref["id"]),
                )
                proto = "tcp" if ref["type"] in ("tcp", "fixed-tcp") else "udp"
                plane_db.conn.execute(
                    "INSERT INTO rule_services(rule_id, protocol, port) VALUES (?, ?, ?)",
                    (rule_id, proto, int(ref["port"])),
                )
            else:
                plane_db.conn.execute(
                    "INSERT INTO rule_service_refs(rule_id, ref_kind, ref_id) VALUES (?, 'service_group', ?)",
                    (rule_id, ref["id"]),
                )
                for member in expand_service_ref(plane_db, service):
                    proto = "tcp" if member["type"] in ("tcp", "fixed-tcp") else "udp"
                    plane_db.conn.execute(
                        "INSERT OR IGNORE INTO rule_services(rule_id, protocol, port) VALUES (?, ?, ?)",
                        (rule_id, proto, int(member["port"])),
                    )
        result = {"entity": {"type": "%s-access" % plane, "id": rule_id, "name": name}, "operation": op}
        if expiry_note is not None:
            result["after"] = expiry_note
        return result

    impact = None
    if (
        enabled is False
        and existing is not None
        and bool(existing["enabled"])
    ):
        impact = last_enabled_rule_mutation_impact(
            plane_db, plane, name, disabling=True
        )
    elif existing is not None:
        impact = access_rule_update_security_impact(
            plane_db,
            plane,
            name,
            source=source,
            destination=destination,
            service=service,
            enabled=enabled,
            expires=None if expires_restore else expires,
        )

    policy = get_access_policy(plane_db, plane)
    if (plane == "remote" and str(mode or "").lower() == "blacklist" and policy["mode"] is None
            and policy["enforcement"] == "enabled"):
        impact = first_blacklist_impact()
    return plane_db._mutate(
        "set %s-access %s" % (plane, name),
        "set access rule",
        write,
        expected=_reviewed_row("policy_rules", existing),
        impact=impact,
        confirm=confirm,
    )


def unset_access_rule(
    plane_db, family: str, name: str, *, confirm: Optional[bool] = None
) -> dict:
    plane = _plane_key(family)
    return plane_db.unset_rule(plane, name, confirm=confirm)


# ---------------------------------------------------------------------------
# Policy evaluation (BLACKLIST / WHITELIST)
# ---------------------------------------------------------------------------


def _representative_ip_from_value(value: str) -> str:
    """Pick a concrete IP for policy test when the selector is a CIDR."""
    text = str(value or "").strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ControlPlaneError(cli_error("Value '%s' is not a usable IP or CIDR." % text)) from exc
    return str(next(iter(net.hosts()), net.network_address))


def _network_or_none(text):
    """The stored value as a network; None for a name, which has no place among addresses."""
    try:
        return ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        return None


def _test_points(plane_db, leaf: str, concrete: str) -> list[tuple[str, str]]:
    """(label, address) for each part of a CIDR Object that a Rule can treat differently.

    A decision can change only where a stored network or address begins or ends.
    """
    obj = plane_db.get_object(leaf)
    if obj is None or obj["type"] != "network":
        return [(leaf, concrete)]
    tested = ipaddress.ip_network(plane_db._object_values(obj["id"])[0], strict=False)
    starts = {ipaddress.ip_address(concrete)}
    for (text,) in plane_db.conn.execute(
        "SELECT normalized FROM object_values UNION SELECT address FROM endpoint_addresses WHERE active = 1"
    ).fetchall():
        other = _network_or_none(text)
        if other is None or other.version != tested.version or not other.overlaps(tested):
            continue
        starts.add(max(other.network_address, tested.network_address))
        if other.broadcast_address < tested.broadcast_address:
            starts.add(other.broadcast_address + 1)
    if len(starts) == 1:
        return [(leaf, concrete)]
    return [("%s from %s" % (leaf, start), str(start)) for start in sorted(starts)]


def _resolve_test_source_ip(plane_db, source_name: str) -> str:
    """Resolve a concrete Network Object to a runtime-equivalent source IP."""
    from drlink_control_plane import membership_eligible

    obj = plane_db.get_object(source_name)
    if obj is not None:
        if obj["type"] == "managed_endpoint":
            for addr in plane_db.endpoint_addresses(obj["name"]):
                if addr.get("active") and membership_eligible(str(addr.get("address") or "")):
                    return str(addr["address"])
            raise ControlPlaneError(
                cli_error(
                    "Managed Host '%s' has no usable address for policy test." % source_name,
                    next_step="Ensure the Agent has reported addresses, then retry.",
                )
            )
        vals = plane_db._object_values(obj["id"])
        if not vals:
            raise ControlPlaneError(cli_error("Network Object '%s' has no value." % source_name))
        if obj["type"] == "fqdn":
            # FQDN sources are unusual; still allow exact-string evaluation via host match path.
            return str(vals[0])
        return _representative_ip_from_value(vals[0])
    raise ControlPlaneError(
        cli_error(
            "Network Object '%s' was not found." % source_name,
            expected="  Network Object or Network Group",
            next_step="Use:\n  show network-objects\n  show network-groups",
        )
    )


def _resolve_test_destination(plane_db, destination_name: str, *, plane: str) -> str:
    """Resolve a concrete Network Object to a runtime-equivalent destination token."""
    obj = plane_db.get_object(destination_name)
    if obj is not None:
        if obj["type"] == "managed_endpoint":
            # Remote Access runtime matches Managed Host by identity as well as address.
            if plane == "remote":
                return obj["name"]
            raise ControlPlaneError(
                cli_error(
                    "Managed Host cannot be used as an Internet Access destination.",
                    expected="  IP, CIDR, or FQDN Network Object, or a Network Group containing those Objects",
                    next_step="Use an IP, CIDR, or FQDN Network Object as destination.\nUse:\n  show network-objects\n  show network-groups",
                )
            )
        vals = plane_db._object_values(obj["id"])
        if not vals:
            raise ControlPlaneError(cli_error("Network Object '%s' has no value." % destination_name))
        if obj["type"] == "fqdn":
            return str(vals[0]).rstrip(".").lower()
        if obj["type"] == "network":
            return _representative_ip_from_value(vals[0])
        return str(vals[0])
    # Allow literal IP / hostname tokens for AI/operator convenience.
    try:
        return str(ipaddress.ip_address(str(destination_name).strip()))
    except ValueError:
        pass
    if plane == "internet" and "." in str(destination_name):
        return str(destination_name).rstrip(".").lower()
    raise ControlPlaneError(
        cli_error(
            "Network Object '%s' was not found." % destination_name,
            expected="  Network Object or Network Group",
            next_step="Use:\n  show network-objects\n  show network-groups",
        )
    )


def _resolve_test_service(plane_db, service_name: str) -> tuple[str, int]:
    """Resolve a concrete Service Object to protocol + port used by runtime matching."""
    sobj = get_service_object(plane_db, service_name)
    if sobj is None:
        raise ControlPlaneError(
            cli_error(
                "Service Object '%s' was not found." % service_name,
                expected="  Service Object",
                next_step="Use:\n  show service-objects",
            )
        )
    stype = str(sobj["type"] or "tcp").lower()
    proto = "tcp" if stype in ("tcp", "fixed-tcp", "http", "https") else stype
    return proto, int(sobj["port"])


def _network_test_leaves(plane_db, selector: str, *, role: str) -> tuple[bool, list[str]]:
    """Expand a Network Object/Group selector to deterministic leaf Object names."""
    obj = plane_db.get_object(selector)
    grp = plane_db.get_object_group(selector)
    if obj is not None and grp is not None:
        raise ControlPlaneError(
            _ambiguous_public_name_error(selector, "Network Object", "Network Group")
        )
    if obj is not None:
        return False, [str(obj["name"])]
    if grp is not None:
        members = plane_db._expand_group_members(grp["id"], set())
        if not members:
            raise ControlPlaneError(
                cli_error(
                    "Network Group '%s' has no members." % selector,
                    expected="  Network Group with at least one Network Object",
                    next_step="Inspect the group and select a populated group or Network Object.\nUse:\n  show network-group %s\n  show network-objects" % selector,
                )
            )
        names = []
        seen = set()
        for mem in members:
            name = str(mem["name"])
            key = name.lower()
            if key in seen:
                continue
            seen.add(key)
            names.append(name)
        return True, names
    if role == "destination":
        # Literal tokens are treated as a single concrete leaf.
        return False, [str(selector)]
    raise ControlPlaneError(
        cli_error(
            "Network Object '%s' was not found." % selector,
            expected="  Network Object or Network Group",
            next_step="Use:\n  show network-objects\n  show network-groups",
        )
    )


def _service_test_leaves(plane_db, selector: str) -> tuple[bool, list[str]]:
    """Expand a Service Object/Group selector to deterministic leaf Service Object names."""
    kind, ref = resolve_service_ref(plane_db, selector)
    if kind == "service_object":
        return False, [str(ref["name"])]
    grp = ref
    members = [
        r
        for r in plane_db.conn.execute(
            "SELECT s.name AS name FROM service_group_members m "
            "JOIN service_objects s ON s.id = m.service_object_id "
            "WHERE m.group_id = ? ORDER BY s.name COLLATE NOCASE",
            (grp["id"],),
        )
    ]
    if not members:
        raise ControlPlaneError(
            cli_error(
                "Service Group '%s' has no members." % selector,
                expected="  Service Group with at least one supported Service Object",
                next_step="Inspect the group and select a populated group or Service Object.\nUse:\n  show service-group %s\n  show service-objects" % selector,
            )
        )
    names = []
    seen = set()
    for mem in members:
        name = str(mem["name"])
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        names.append(name)
    return True, names


def _aggregate_group_test_result(member_results: list[dict]) -> tuple[str, bool]:
    """ALLOW only when every concrete member/combination is ALLOW; else DENY."""
    outcomes = [str(item.get("result") or "DENY").upper() for item in member_results]
    if outcomes and all(item == "ALLOW" for item in outcomes):
        return "ALLOW", False
    mixed = len(set(outcomes)) > 1
    return "DENY", mixed


def _evaluate_resolved_access(
    plane_db,
    plane: str,
    *,
    src: str,
    dest: str,
    proto: str,
    prt: int,
    resolve_fn: Optional[Callable[[str], list[str]]] = None,
) -> dict:
    """Run one concrete Remote/Internet evaluation through runtime-equivalent APIs."""
    if str(proto).lower() == "udp":
        if plane == "internet":
            message = "Internet Access v2.4 has a TCP/HTTP/HTTPS CONNECT datapath only; UDP Service Objects cannot be selected."
            expected = "  TCP/HTTP/HTTPS Service Object, or a Service Group containing supported Objects"
        else:
            message = "Remote Access supports TCP and Fixed TCP only; UDP Service Objects cannot be selected."
            expected = "  TCP or Fixed TCP Service Object, or a Service Group containing supported Objects"
        raise ControlPlaneError(
            cli_error(
                message,
                expected=expected,
                next_step="Select a supported Service Object or Group.\nUse:\n  show service-objects\n  show service-groups",
            )
        )
    if plane == "remote":
        evaluation = plane_db.evaluate_remote_access(str(src), str(dest), str(proto), int(prt))
    else:
        candidate_ips = None
        dest_s = str(dest)
        try:
            candidate_ips = [ipaddress.ip_address(dest_s).compressed]
        except ValueError:
            resolver = resolve_fn
            if resolver is None:
                import socket as _socket

                def _default_resolve(hostname: str) -> list[str]:
                    results = _socket.getaddrinfo(hostname, None, type=_socket.SOCK_STREAM)
                    seen = set()
                    out = []
                    for _family, _type, _proto, _canon, sockaddr in results:
                        ip = sockaddr[0]
                        if ip in seen:
                            continue
                        seen.add(ip)
                        out.append(ip)
                    return out

                resolver = _default_resolve
            try:
                import frp_egress_control as EG

                candidate_ips = EG.validate_resolved_addresses(list(resolver(dest_s)))
            except Exception as exc:
                raise ControlPlaneError(
                    cli_error(
                        "Internet Access test could not resolve destination '%s': %s"
                        % (dest_s, exc)
                    )
                ) from exc
        evaluation = plane_db.evaluate_internet_access(
            str(src), dest_s, int(prt), str(proto), candidate_ips=candidate_ips
        )
    action = str(evaluation.get("effective") or evaluation.get("action") or "DENY").upper()
    return {
        "mode": evaluation.get("mode"),
        "enforcement": evaluation.get("enforcement"),
        "matched_rules": list(evaluation.get("matched_rules") or []),
        "result": action,
        "plane": plane,
        "authorized_candidates": list(evaluation.get("authorized_candidates") or []),
        "candidate_ips": list(evaluation.get("candidate_ips") or []),
        "reason": evaluation.get("reason") if action != "ALLOW" and evaluation.get("ambiguous_managed_source_rules") else None,
    }


def evaluate_selector_policy(
    plane_db,
    family: str,
    *,
    source_name: Optional[str],
    destination_name: Optional[str],
    service_name: Optional[str],
    resolve_fn: Optional[Callable[[str], list[str]]] = None,
) -> dict:
    """Evaluate Remote/Internet Access using runtime-equivalent semantics.

    Named Object selectors are resolved to canonical values (IP/FQDN/protocol/port)
    so Object identity alone never decides the match — matching the datapath.

    When a public test selector is a Network/Service Group, every leaf member
    combination is evaluated. Top-level ALLOW requires unanimous ALLOW; mixed
    outcomes aggregate to DENY with explicit member/combination detail.

    For Internet Access hostname destinations, ``resolve_fn`` (default: getaddrinfo)
    supplies the same validated candidate set the gateway uses for IP/CIDR matching.
    """
    plane = _plane_key(family)

    # Public CLI path: named selectors → resolve → same evaluators as runtime.
    if source_name is None or destination_name is None or service_name is None:
        raise ControlPlaneError(
            cli_error(
                "Policy test requires source, destination, and service.",
                expected="  source\n  destination\n  service",
            )
        )
    src_is_group, src_leaves = _network_test_leaves(
        plane_db, source_name, role="source"
    )
    dst_is_group, dst_leaves = _network_test_leaves(
        plane_db, destination_name, role="destination"
    )
    svc_is_group, svc_leaves = _service_test_leaves(plane_db, service_name)
    def evaluate_leaves(src_leaf, dst_leaf, svc_leaf):
        """One result for each part of the tested ranges with a result of its own."""
        proto, prt = _resolve_test_service(plane_db, svc_leaf)
        src_points = _test_points(plane_db, src_leaf, _resolve_test_source_ip(plane_db, src_leaf))
        dst_points = _test_points(plane_db, dst_leaf, _resolve_test_destination(plane_db, dst_leaf, plane=plane))
        found = [(src_label, dst_label, _evaluate_resolved_access(
            plane_db, plane, src=src, dest=dest, proto=proto, prt=prt, resolve_fn=resolve_fn))
            for src_label, src in src_points for dst_label, dest in dst_points]
        if len({(one["result"], tuple(one["matched_rules"])) for _s, _d, one in found}) == 1:
            return [(src_leaf, dst_leaf, found[0][2])]
        return found

    group_test = src_is_group or dst_is_group or svc_is_group
    if not group_test:
        found = evaluate_leaves(src_leaves[0], dst_leaves[0], svc_leaves[0])
        if len(found) == 1:
            return found[0][2]

    member_results: list[dict] = []
    matched_union: list[str] = []
    matched_seen = set()
    mode = None
    enforcement = None
    for src_leaf in src_leaves:
        for dst_leaf in dst_leaves:
            for svc_leaf in svc_leaves:
                for src_label, dst_label, one in evaluate_leaves(src_leaf, dst_leaf, svc_leaf):
                    if mode is None:
                        mode = one.get("mode")
                        enforcement = one.get("enforcement")
                    rules = list(one.get("matched_rules") or [])
                    for rule in rules:
                        key = str(rule).lower()
                        if key in matched_seen:
                            continue
                        matched_seen.add(key)
                        matched_union.append(rule)
                    member_results.append(
                        {
                            "source": src_label,
                            "destination": dst_label,
                            "service": svc_leaf,
                            "result": one["result"],
                            "matched_rules": rules,
                        }
                    )
    aggregate, mixed = _aggregate_group_test_result(member_results)
    out = {
        "mode": mode,
        "enforcement": enforcement,
        "matched_rules": matched_union,
        "result": aggregate,
        "plane": plane,
        "member_results": member_results,
        "group_test": True,
        "mixed": mixed,
        "authorized_candidates": [],
        "candidate_ips": [],
    }
    if mixed:
        out["reason"] = (
            "mixed group member outcomes; aggregate DENY "
            "(ALLOW only when every member combination allows)" if group_test else
            "parts of the tested range have different results; aggregate DENY "
            "(ALLOW only when the whole range is allowed)"
        )
    return out


def _managed_host_group_inventory(plane_db) -> dict:
    # Public Managed Host Group commands own this inventory, not the legacy
    # SQLite client_groups table. Read and validate its current atomic snapshot.
    from frp_client_registry import load_server_registry
    try:
        return _valid_group_inventory(load_server_registry(plane_db.root or "")[2])
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def _valid_group_inventory(state) -> dict:
    from frp_client_registry import validate_group_invariants
    try:
        if (not isinstance(state, dict) or state.get("schema_version") != 2
                or not isinstance(state.get("clients"), dict)
                or any(not isinstance(c, dict) for c in state["clients"].values())):
            return {}
        return validate_group_invariants(state)
    except (ValueError, TypeError, KeyError):
        return {}


def list_ai_managed_host_groups(plane_db) -> dict:
    return {gid: group["name"] for gid, group in
            (_managed_host_group_inventory(plane_db).get("groups") or {}).items()}


def resolve_managed_host_group_target(plane_db, selector: str) -> str:
    value = selector[len(MANAGED_HOST_GROUP_PREFIX):]
    groups = list_ai_managed_host_groups(plane_db)
    # An immutable ID takes precedence and never falls back to a name.
    if re.fullmatch(r"grp_[0-9a-f]{8}", value):
        if value in groups:
            return value
    else:
        matches = [gid for gid, name in groups.items() if name.lower() == value.lower()]
        if len(matches) == 1:
            return matches[0]
    raise ControlPlaneError(cli_error("Managed Host Group is missing or its inventory is invalid."))


def _managed_host_group_matches(plane_db, group_id, name, inventory) -> bool:
    if group_id not in (inventory.get("groups") or {}):
        return False
    row = plane_db.conn.execute(
        "SELECT c.id FROM objects o JOIN managed_endpoints e ON e.object_id=o.id "
        "JOIN clients c ON c.id=e.client_id WHERE o.name=? COLLATE NOCASE "
        "AND o.type='managed_endpoint' AND o.origin='managed' AND o.status='active' "
        "AND c.trust_status='trusted' AND lower(c.status) NOT IN ('retired','removed','deleted') LIMIT 1",
        (name,),
    ).fetchone()
    if row is None:
        return False
    return group_id in (inventory["clients"].get(row["id"], {}).get("group_ids") or [])


def _trusted_managed_host_matches(plane_db, name: str) -> bool:
    # Match only an actual current, trusted, active Managed Host endpoint.
    # No wildcard, object-group name, IP alias or native Server target.
    return plane_db.conn.execute(
        "SELECT 1 FROM objects o JOIN managed_endpoints e ON e.object_id=o.id "
        "JOIN clients c ON c.id=e.client_id WHERE o.name=? COLLATE NOCASE "
        "AND o.type='managed_endpoint' AND o.origin='managed' AND o.status='active' "
        "AND c.trust_status='trusted' AND lower(c.status) NOT IN ('retired','removed','deleted') LIMIT 1", (name,)
    ).fetchone() is not None


def _ref_name_match(plane_db, ref_kind: str, ref_id: str, name: str) -> bool:
    if ref_kind == TRUSTED_MANAGED_HOSTS_KIND:
        return ref_id == TRUSTED_MANAGED_HOSTS_REF_ID and _trusted_managed_host_matches(plane_db, name)
    if ref_kind == MANAGED_HOST_GROUP_KIND:
        return _managed_host_group_matches(plane_db, ref_id, name, _managed_host_group_inventory(plane_db))
    # Built-in Server target is never resolved through a user-created Network Object.
    if ref_kind == "server":
        return ref_id == SERVER_SELF_REF_ID and name == SERVER_SELF_TARGET
    if ref_kind == "object":
        obj = plane_db.conn.execute("SELECT name FROM objects WHERE id = ?", (ref_id,)).fetchone()
        return bool(obj and obj["name"].lower() == name.lower())
    grp = plane_db.conn.execute("SELECT name FROM object_groups WHERE id = ?", (ref_id,)).fetchone()
    if grp and grp["name"].lower() == name.lower():
        return True
    members = plane_db._expand_group_members(ref_id, set())
    return any(m["name"].lower() == name.lower() for m in members)


def format_policy_test(family: str, evaluation: dict, selectors: dict, remote_service: Optional[dict] = None) -> str:
    titles = {
        "remote": "Remote Access Test",
        "internet": "Internet Access Test",
        "ai": "AI Access Test",
    }
    plane = evaluation["plane"]
    mode = evaluation.get("mode")
    enforcement = evaluation.get("enforcement")
    display_enforcement = "-" if mode is None else str(enforcement).upper()
    lines = [
        titles.get(plane, "Access Test"),
        "=" * len(titles.get(plane, "Access Test")),
        "",
        "Mode        : %s" % (str(mode).upper() if mode else "No Policy"),
        "Enforcement : %s" % display_enforcement,
        "",
    ]
    if plane in ("internet", "ai"):
        readiness, recovery = restricted_policy_readiness(plane, mode, enforcement)
        lines.insert(5, "Readiness   : %s" % readiness)
        if recovery:
            lines.insert(6, "Recovery    : %s" % recovery)
    for key, label in (
        ("source", "Source"),
        ("destination", "Destination"),
        ("service", "Service"),
        ("permission", "Permission"),
        ("path", "Path"),
    ):
        if key in selectors and selectors[key] is not None:
            lines.append("%-12s: %s" % (label, selectors[key]))
    lines.append("")
    lines.append("Matched Rules:")
    if evaluation["matched_rules"]:
        for name in evaluation["matched_rules"]:
            lines.append("  %s" % name)
    else:
        lines.append("  (none)")
    lines.extend(["", "Effective Result:", "  %s" % evaluation["result"]])
    reason = evaluation.get("reason")
    if reason:
        lines.extend(["", "Reason:", "  %s" % reason])
    member_results = evaluation.get("member_results") or []
    if member_results:
        lines.extend(["", "Member Results:"])
        for item in member_results:
            rules = list(item.get("matched_rules") or [])
            rule_suffix = (" [%s]" % ", ".join(rules)) if rules else ""
            if "permission" in item:
                lines.append(
                    "  permission=%s => %s%s"
                    % (item.get("permission"), item.get("result"), rule_suffix)
                )
            else:
                lines.append(
                    "  source=%s destination=%s service=%s => %s%s"
                    % (
                        item.get("source"),
                        item.get("destination"),
                        item.get("service"),
                        item.get("result"),
                        rule_suffix,
                    )
                )
    if evaluation.get("path_required"):
        lines.extend(
            [
                "",
                "Note:",
                "  Provide path <PATH> to evaluate file permission against path scopes.",
            ]
        )
    if remote_service:
        lines.extend(
            [
                "",
                "Remote Service:",
                "  %s" % remote_service.get("name", "-"),
                "",
                "Status:",
                "  %s" % remote_service.get("status", "-"),
                "",
                "Policy Result:",
                "  %s" % evaluation["result"],
                "",
                "Connectivity Result:",
                "  %s"
                % (
                    "AVAILABLE"
                    if remote_service.get("status") == "HEALTHY"
                    else "UNAVAILABLE"
                ),
            ]
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# AI Access
# ---------------------------------------------------------------------------


# Preserve the previously persisted explicit owner group membership lifecycle
# on upgrade. Authentication must never create a new access policy.
MCP_OWNER_PRINCIPAL_META = "mcp_owner_operator_approved_principal"
MCP_OWNER_PERMISSION = "mcp-owner-all"
MCP_OWNER_HOST_GROUP = "mcp-owner-managed-hosts"
MCP_OWNER_RULE = "mcp-owner-full-access"


def enroll_managed_host_in_owner_mcp_access(plane_db, client_id: str) -> dict:
    """Extend the owner-approved group only after authenticated enrollment."""
    owner = plane_db.conn.execute(
        "SELECT value FROM system_meta WHERE key=?",
        (MCP_OWNER_PRINCIPAL_META,),
    ).fetchone()
    if owner is None:
        return {"operation": "noop", "reason": "no owner approval"}
    principal = plane_db.conn.execute(
        "SELECT * FROM ai_principals WHERE id=?", (owner["value"],)
    ).fetchone()
    if (principal is None or not principal["enabled"] or
        str(principal["credential_status"] or "").lower() not in ("verified", "active")):
        return {"operation": "noop", "reason": "owner not verified"}
    group = plane_db.get_object_group(MCP_OWNER_HOST_GROUP)
    if group is None:
        return {"operation": "noop", "reason": "previous owner group no longer exists"}
    rule = plane_db.conn.execute(
        "SELECT 1 FROM ai_policy_rules WHERE name=? COLLATE NOCASE "
        "AND source_identity_id=? AND destination_ref_kind='group' AND destination_ref_id=?",
        (MCP_OWNER_RULE, owner["value"], group["id"]),
    ).fetchone()
    if rule is None:
        return {"operation": "noop", "reason": "previous owner rule no longer references group"}
    endpoint = plane_db.conn.execute(
        "SELECT o.id FROM objects o JOIN managed_endpoints e ON e.object_id=o.id "
        "JOIN clients c ON c.id=e.client_id "
        "WHERE c.id=? AND c.trust_status='trusted' "
        "AND o.type='managed_endpoint' AND o.origin='managed' AND o.status='active'",
        (client_id,),
    ).fetchone()
    if endpoint is None:
        return {"operation": "noop", "reason": "no trusted Managed Host"}
    exists = plane_db.conn.execute(
        "SELECT 1 FROM object_group_members WHERE group_id=? "
        "AND member_kind='object' AND member_id=?",
        (group["id"], endpoint["id"]),
    ).fetchone()
    if exists:
        return {"operation": "noop", "reason": "already enrolled"}

    def write():
        plane_db.conn.execute(
            "INSERT OR IGNORE INTO object_group_members(group_id,member_kind,member_id) "
            "VALUES(?,'object',?)", (group["id"], endpoint["id"]),
        )
        plane_db.conn.execute(
            "UPDATE object_groups SET row_version=row_version+1, updated_at=? WHERE id=?",
            (utc_now_iso(), group["id"]),
        )
        return {
            "entity": {"type": "ai-access", "id": group["id"], "name": MCP_OWNER_HOST_GROUP},
            "operation": "extend",
            "after": "authenticated Managed Host enrollment into approved owner group",
        }

    return plane_db._mutate(
        "enroll Managed Host in operator-approved MCP owner group",
        "bound new enrolled Agent to operator-approved owner",
        write,
    )


def normalize_ai_execution_binding(value: dict) -> dict:
    """Validate exact, case-sensitive OS account names and one explicit default."""
    if not isinstance(value, dict) or set(value) != {"default", "accounts"}:
        raise ControlPlaneError("Execution requires default and accounts")
    accounts = value["accounts"]
    default = value["default"]
    if (not isinstance(accounts, list) or not accounts or len(accounts) > 128
            or any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}[$]?", name)
                   for name in accounts)
            or len(set(accounts)) != len(accounts)
            or not isinstance(default, str) or default not in accounts):
        raise ControlPlaneError("Execution requires unique exact accounts and an allowed default")
    return {"default": default, "accounts": sorted(accounts)}


def normalize_approved_execution_profile(value: dict) -> dict:
    """Canonical UEI approval evidence from the target's protected local owner.

    Shape validation is not attestation. A remote receiver must authenticate
    the target, freshness and approval generation via existing signed transport.
    No model-supplied profile may reach the resolver.
    """
    def fail():
        raise ControlPlaneError("Invalid approved execution profile")
    def account_name(name):
        return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}[$]?", name)
    def hex_digest(item):
        return isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item)
    def os_id(item):
        return type(item) is int and 0 <= item < 2**32-1
    def posix_path(item):
        return (isinstance(item, str) and item.startswith('/') and not item.startswith('//')
                and '\x00' not in item and len(item) <= 4096
                and (item == '/' or all(part not in ('', '.', '..') for part in item[1:].split('/'))))
    if (not isinstance(value, dict) or set(value) != {'version','generation','default','accounts'}
            or type(value['version']) is not int or value['version'] != 1
            or not hex_digest(value['generation']) or not account_name(value['default'])
            or not isinstance(value['accounts'], dict) or not 1 <= len(value['accounts']) <= 128
            or value['default'] not in value['accounts']):
        fail()
    entries = {}
    for name, entry in value['accounts'].items():
        if (not account_name(name) or not isinstance(entry, dict)
                or set(entry) != {'identity','administrative','roots','cwd'}
                or type(entry['administrative']) is not bool or not posix_path(entry['cwd'])
                or not isinstance(entry['roots'], list) or not 1 <= len(entry['roots']) <= 128
                or not all(posix_path(root) for root in entry['roots'])
                or len(set(entry['roots'])) != len(entry['roots'])):
            fail()
        ident = entry['identity']
        if (not isinstance(ident, dict) or set(ident) != {'name','uid','gid','home','groups','shell','source'}
                or ident['name'] != name or not os_id(ident['uid']) or not os_id(ident['gid'])
                or not posix_path(ident['home']) or not isinstance(ident['shell'], str)
                or '\x00' in ident['shell'] or len(ident['shell']) > 4096
                or not hex_digest(ident['source']) or not isinstance(ident['groups'], list)
                or not 1 <= len(ident['groups']) <= 65536 or not all(os_id(g) for g in ident['groups'])
                or ident['groups'] != sorted(set(ident['groups'])) or ident['gid'] not in ident['groups']
                or (ident['uid'] == 0 and not entry['administrative'])):
            fail()
        if not any(root == '/' or entry['cwd'] == root or entry['cwd'].startswith(root + '/') for root in entry['roots']):
            fail()
        entries[name] = {'identity': dict(ident, groups=list(ident['groups'])),
                         'administrative': entry['administrative'],
                         'roots': sorted(entry['roots']), 'cwd': entry['cwd']}
    return {'version':1,'generation':value['generation'],'default':value['default'],'accounts':entries}


def normalize_uei_execution_binding(value: dict) -> dict:
    """Canonical stored execution intent; local approval remains independent."""
    if isinstance(value, dict) and value == {'mode':'host-default'}:
        return {'mode':'host-default'}
    return normalize_ai_execution_binding(value)


def _parse_uei_execution_binding(raw: str) -> dict:
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate execution binding field")
            result[key] = value
        return result
    return normalize_uei_execution_binding(json.loads(raw, object_pairs_hook=unique))


def ai_rule_execution(row) -> Optional[dict]:
    raw = row["execution_json"]
    if raw is None:
        return None
    try:
        return _parse_uei_execution_binding(raw)
    except (ValueError, TypeError):
        raise ControlPlaneError("Invalid stored AI execution binding") from None


def set_ai_access_rule(
    plane_db,
    name: str,
    *,
    mode: Optional[str] = None,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    permission: Optional[str] = None,
    paths: Optional[list[str]] = None,
    execution: Optional[dict] = None,
    clear_execution: bool = False,
    job_timeout_seconds: Any = _UNSET_JOB_TIMEOUT,
    enabled: Optional[bool] = None,
    oneshot: bool = False,
    confirm: Optional[bool] = None,
    expires: Optional[str] = None,
    expires_restore: bool = False,
    create_only: bool = False,
) -> dict:
    name = validate_public_name(name, "Rule name")
    if create_only:
        _refuse_existing(plane_db, "ai-access", name)
    existing = plane_db.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    if expires is not None:
        _validate_rule_expiry_request(
            plane_db, "ai", expires, mode=mode, action=None, allow_past=expires_restore
        )
    if execution is not None:
        execution = normalize_uei_execution_binding(execution)
    if job_timeout_seconds is not _UNSET_JOB_TIMEOUT and job_timeout_seconds is not None and (
        isinstance(job_timeout_seconds, bool) or not isinstance(job_timeout_seconds, int)
        or not 1 <= job_timeout_seconds <= 86400
    ):
        raise ControlPlaneError("Job timeout cap must be an integer from 1 to 86400 seconds.")
    server_target = (destination == SERVER_SELF_TARGET if destination is not None else
                     existing is not None and existing["destination_ref_kind"] == "server"
                     and existing["destination_ref_id"] == SERVER_SELF_REF_ID)
    prior_execution=ai_rule_execution(existing) if existing is not None and not clear_execution else None
    if prior_execution is not None and destination is not None:
        # A binding belongs to one reviewed destination, never an implicit retarget.
        if not server_target or existing["destination_ref_kind"]!="server":
            old_kind=existing["destination_ref_kind"]
            old_ref=existing["destination_ref_id"]
            if destination==SERVER_SELF_TARGET:
                target=("server",SERVER_SELF_REF_ID)
            elif destination==TRUSTED_MANAGED_HOSTS_TARGET:
                target=(TRUSTED_MANAGED_HOSTS_KIND,TRUSTED_MANAGED_HOSTS_REF_ID)
            elif destination.startswith(MANAGED_HOST_GROUP_PREFIX):
                target=(MANAGED_HOST_GROUP_KIND,resolve_managed_host_group_target(plane_db,destination))
            else:
                kind,ref=plane_db.resolve_ref(destination);target=(kind,ref["id"])
            if target!=(old_kind,old_ref) and execution is None:
                raise ControlPlaneError("Account-bound Rule retarget requires a fresh execution binding. No changes were applied.")
    binding=execution if execution is not None else prior_execution
    if (not server_target and binding is not None and binding!={"mode":"host-default"}
            and (execution is not None or destination is not None or enabled is True)):
        # Explicit names are meaningful only on one negotiated enrolled host.
        client=None
        if destination is not None and destination!=TRUSTED_MANAGED_HOSTS_TARGET and not destination.startswith(MANAGED_HOST_GROUP_PREFIX):
            obj=plane_db.get_object(destination)
            if obj is not None:client=plane_db.client_for_endpoint(obj["id"])
        elif destination is None and existing is not None and existing["destination_ref_kind"]=="object":
            client=plane_db.client_for_endpoint(existing["destination_ref_id"])
        if (client is None or client["ai_execution_version"]!=1 or not client["ai_execution_profile_json"]
                or not client["ai_execution_enrollment"] or client["ai_executor_platform"]=="windows"):
            raise ControlPlaneError("Explicit execution accounts require one negotiated Managed Host or server:self. No changes were applied.")
        profile=normalize_approved_execution_profile(json.loads(client["ai_execution_profile_json"]))
        if not set(binding["accounts"])<=set(profile["accounts"]):
            raise ControlPlaneError("Execution accounts are not in the target's reported approved profile. No changes were applied.")
    if oneshot and existing is None:
        missing = []
        if source is None:
            missing.append("source")
        if destination is None:
            missing.append("destination")
        if permission is None:
            missing.append("permission")
        if enabled is None:
            missing.append("enabled|disabled")
        if missing:
            raise ControlPlaneError(
                "ERROR:\nAI Access rule is incomplete.\n\nMissing:\n%s\n\nNo changes were applied."
                % ("\n".join("  %s" % m for m in missing))
            )
    if source is not None:
        principal = plane_db.get_principal(source)
        if not principal:
            raise ControlPlaneError(
                cli_error(
                    "Required AI Identity '%s' does not exist." % source,
                    next_step="Authenticate/bind the AI Identity first.",
                )
            )
        status = str(principal["credential_status"] or "").lower()
        if status not in ("verified", "active"):
            raise ControlPlaneError(
                "ERROR:\nAI Identity '%s' is not VERIFIED.\n\n"
                "Authentication is required before AI Access authorization.\n\n"
                "No changes were applied." % source
            )
    if destination is not None and destination.startswith(MANAGED_HOST_GROUP_PREFIX):
        destination = MANAGED_HOST_GROUP_PREFIX + resolve_managed_host_group_target(plane_db, destination)
    elif destination is not None and destination not in (SERVER_SELF_TARGET, TRUSTED_MANAGED_HOSTS_TARGET):
        try:
            plane_db.resolve_ref(destination)
        except ControlPlaneError:
            raise ControlPlaneError(
                cli_error(
                    "Required Network Object '%s' does not exist." % destination,
                    next_step=(
                        "Create the required Network Object first,\n"
                        "or use a ConfigurationBundle to create the dependencies and Rule together."
                    ),
                )
            ) from None
    if permission is not None:
        expand_permissions(plane_db, permission)
    # A previously reviewed management account set cannot be reused as a
    # read-only executor binding. Validate the canonical Rule on every
    # account/permission edit, including ConfigurationBundle apply.
    if enabled is not False and (permission is not None or execution is not None or enabled is True):
        wanted = (expand_permissions(plane_db, permission) if permission is not None else
                  _ai_rule_permissions(plane_db, existing) if existing is not None else set())
        read_only = wanted <= {"host-info","process-read","file-read"} and bool(wanted & {"process-read","file-read"})
        prior = ai_rule_execution(existing) if existing is not None else None
        binding = execution if execution is not None else prior
        if read_only and binding is not None and binding!={"mode":"host-default"} and (len(binding["accounts"]) != 1 or binding["default"] == "root"):
            raise ControlPlaneError(
                "Read-only This Server access requires a single nonprivileged reader binding. "
                "Review the Rule in set ai-access or explicitly supply the configured reader; no changes were applied.")

    def write():
        ensure_policy_mode(plane_db, "ai", mode or "whitelist", oneshot=oneshot and existing is None)
        now = utc_now_iso()
        if existing is None:
            rid = _new_id("air")
            plane_db.conn.execute(
                "INSERT INTO ai_policy_rules"
                "(id, name, enabled, source_identity_id, destination_ref_kind, destination_ref_id, "
                "permission_ref_kind, permission_ref_id, description, row_version, created_at, updated_at) "
                "VALUES (?, ?, ?, NULL, NULL, NULL, NULL, NULL, '', 1, ?, ?)",
                (rid, name, 1 if enabled else 0, now, now),
            )
            rule_id = rid
            op = "create"
        else:
            rule_id = existing["id"]
            if enabled is not None:
                plane_db.conn.execute(
                    "UPDATE ai_policy_rules SET enabled = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                    (1 if enabled else 0, now, rule_id),
                )
            op = "update"
        if source is not None:
            principal = plane_db.get_principal(source)
            plane_db.conn.execute(
                "UPDATE ai_policy_rules SET source_identity_id = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (principal["id"], now, rule_id),
            )
        if destination is not None:
            if destination == SERVER_SELF_TARGET:
                kind, ref_id = "server", SERVER_SELF_REF_ID
            elif destination == TRUSTED_MANAGED_HOSTS_TARGET:
                kind, ref_id = TRUSTED_MANAGED_HOSTS_KIND, TRUSTED_MANAGED_HOSTS_REF_ID
            elif destination.startswith(MANAGED_HOST_GROUP_PREFIX):
                kind, ref_id = MANAGED_HOST_GROUP_KIND, destination[len(MANAGED_HOST_GROUP_PREFIX):]
            else:
                kind, ref = plane_db.resolve_ref(destination)
                ref_id = ref["id"]
            plane_db.conn.execute(
                "UPDATE ai_policy_rules SET destination_ref_kind = ?, destination_ref_id = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (kind, ref_id, now, rule_id),
            )
        if permission is not None:
            kind, pref = resolve_permission_ref(plane_db, permission)
            plane_db.conn.execute(
                "UPDATE ai_policy_rules SET permission_ref_kind = ?, "
                "permission_ref_id = ?, row_version = row_version + 1, updated_at = ? WHERE id = ?",
                (kind, pref["id"], now, rule_id),
            )
        # Omitted paths preserve existing scopes on edit; explicit list (including
        # empty) replaces. Create with omit leaves scopes empty (fail-closed).
        expiry_note = None
        if expires is not None:
            expiry_note = _expiry_audit_note(
                _apply_rule_expiry(plane_db, "ai_policy_rules", rule_id, expires, allow_past=expires_restore)
            )
        if paths is not None:
            _replace_ai_policy_path_scopes(plane_db, rule_id, paths)
        if existing is not None and any(value is not None for value in (source, destination, permission, execution)):
            plane_db.conn.execute("UPDATE ai_policy_rules SET execution_carried=0 WHERE id=?", (rule_id,))
        if execution is not None:
            if not server_target or execution=={"mode":"host-default"}:
                from drlink_control_db import retain_uei_security_floor
                retain_uei_security_floor(plane_db.conn)
            plane_db.conn.execute(
                "UPDATE ai_policy_rules SET execution_json=?, row_version=row_version+1, updated_at=? WHERE id=?",
                (json.dumps(execution, sort_keys=True, separators=(",", ":")), now, rule_id),
            )
        if clear_execution and execution is None:
            plane_db.conn.execute(
                "UPDATE ai_policy_rules SET execution_json=NULL, execution_carried=0, row_version=row_version+1, "
                "updated_at=? WHERE id=? AND execution_json IS NOT NULL", (now, rule_id))
        if job_timeout_seconds is not _UNSET_JOB_TIMEOUT:
            plane_db.conn.execute(
                "UPDATE ai_policy_rules SET job_timeout_seconds=?, row_version=row_version+1, updated_at=? WHERE id=?",
                (job_timeout_seconds, now, rule_id),
            )
        result = {"entity": {"type": "ai-access", "id": rule_id, "name": name}, "operation": op}
        if expiry_note is not None:
            result["after"] = expiry_note
        return result

    impact = None
    if (
        enabled is False
        and existing is not None
        and bool(existing["enabled"])
    ):
        impact = last_enabled_rule_mutation_impact(
            plane_db, "ai", name, disabling=True
        )
    elif existing is not None:
        impact = ai_access_rule_update_security_impact(
            plane_db,
            name,
            source=source,
            destination=destination,
            permission=permission,
            paths=paths,
            enabled=enabled,
            expires=None if expires_restore else expires,
        )

    # Account selection is an authority-bearing rule change, even when all
    # existing selectors remain unchanged. Require the usual reviewed apply.
    if execution is not None and (existing is None or ai_rule_execution(existing) != execution):
        if enabled is not False and (existing is None or enabled is True or bool(existing["enabled"])):
            def accounts(binding):
                return ("No execution accounts" if binding is None else
                        "Approved nonadministrative host default" if binding=={"mode":"host-default"}
                        else "Explicit accounts: " + ", ".join(binding["accounts"]))
            impact = _combined_impact([impact, {
                "access_broadened": True, "access_narrowed": False,
                "requires_confirmation": True,
                "warning": "Review AI Access execution accounts and actual OS authority.",
                "affected_rules": [name],
                "before": accounts(ai_rule_execution(existing) if existing is not None else None),
                "after": accounts(execution),
            }])
    return plane_db._mutate(
        "set ai-access %s" % name,
        "set ai access rule",
        write,
        impact=impact,
        confirm=confirm,
        expected=_reviewed_row("ai_policy_rules", existing),
    )


def unset_ai_access_rule(
    plane_db, name: str, *, confirm: Optional[bool] = None
) -> dict:
    name = validate_public_name(name, "Rule name")
    row = plane_db.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    if not row:
        raise ControlPlaneError(cli_error("Rule '%s' was not found." % name))

    def write():
        plane_db.conn.execute("DELETE FROM ai_policy_rules WHERE id = ?", (row["id"],))
        return {
            "entity": {"type": "ai-access", "id": row["id"], "name": name},
            "operation": "delete",
        }

    impact = last_enabled_rule_mutation_impact(
        plane_db, "ai", name, disabling=False
    )
    return plane_db._mutate(
        "unset ai-access %s" % name,
        "delete ai access rule",
        write,
        expected=_reviewed_row("ai_policy_rules", row),
        impact=impact,
        confirm=confirm,
    )


_AI_REF_QUERY_CHUNK = 400
_AI_REF_MISSING = object()


def _ai_ref_names_by_id(plane_db, table: str, ids: list) -> dict:
    """Names of the referenced rows of one table, read in as few statements as
    possible. ``table`` is one of two fixed literals, never caller input."""
    if table not in ("objects", "object_groups"):
        raise ValueError(table)
    names: dict = {}
    for start in range(0, len(ids), _AI_REF_QUERY_CHUNK):
        chunk = ids[start : start + _AI_REF_QUERY_CHUNK]
        marks = ",".join("?" * len(chunk))
        for row in plane_db.conn.execute(
            "SELECT id, name FROM %s WHERE id IN (%s)" % (table, marks), chunk
        ):
            names[row["id"]] = row["name"]
    return names


class _AiDestinationMatcher:
    """Answers ``_ref_name_match`` for the rules of one evaluation.

    The destinations of all candidate rules are read together once per
    evaluation instead of one query per rule. Nothing outlives the evaluation,
    so every tools/call still reads the current database. The answer is the one
    ``_ref_name_match`` gives for the same data.
    """

    def __init__(self, plane_db, rows, destination: str):
        self._plane_db = plane_db
        self._wanted = destination.lower()
        self._objects = _ai_ref_names_by_id(
            plane_db, "objects",
            sorted({r["destination_ref_id"] for r in rows if r["destination_ref_kind"] == "object"}),
        )
        self._groups = _ai_ref_names_by_id(
            plane_db, "object_groups",
            sorted({
                r["destination_ref_id"] for r in rows
                if r["destination_ref_kind"] not in ("server", "object", TRUSTED_MANAGED_HOSTS_KIND, MANAGED_HOST_GROUP_KIND)
            }),
        )
        self._group_members: dict = {}
        self._trusted_host = None
        self._inventory = None

    def matches(self, ref_kind: str, ref_id: str) -> bool:
        if ref_kind == TRUSTED_MANAGED_HOSTS_KIND:
            if self._trusted_host is None:
                self._trusted_host = _trusted_managed_host_matches(self._plane_db, self._wanted)
            return ref_id == TRUSTED_MANAGED_HOSTS_REF_ID and self._trusted_host
        if ref_kind == MANAGED_HOST_GROUP_KIND:
            if self._inventory is None:
                self._inventory = _managed_host_group_inventory(self._plane_db)
            return _managed_host_group_matches(self._plane_db, ref_id, self._wanted, self._inventory)
        if ref_kind == "object":
            name = self._objects.get(ref_id, _AI_REF_MISSING)
            return name is not _AI_REF_MISSING and name.lower() == self._wanted
        name = self._groups.get(ref_id, _AI_REF_MISSING)
        if name is not _AI_REF_MISSING and name.lower() == self._wanted:
            return True
        hit = self._group_members.get(ref_id)
        if hit is None:
            members = self._plane_db._expand_group_members(ref_id, set())
            hit = any(m["name"].lower() == self._wanted for m in members)
            self._group_members[ref_id] = hit
        return hit


def _ai_rule_permissions(plane_db, row) -> set:
    if row["permission_ref_kind"] == "permission_object":
        return {
            r["permission"]
            for r in plane_db.conn.execute(
                "SELECT permission FROM permission_object_members WHERE permission_object_id = ?",
                (row["permission_ref_id"],),
            )
        }
    # The same permission union, read with a single statement even when a
    # group has many members. Dangling members contribute no permissions.
    return {
        r["permission"]
        for r in plane_db.conn.execute(
            "SELECT p.permission FROM permission_group_members g "
            "JOIN permission_object_members p ON p.permission_object_id=g.permission_object_id "
            "WHERE g.group_id=?", (row["permission_ref_id"],)
        )
    }


def ai_authorization_valid_until(plane_db, decision) -> Optional[str]:
    """Latest instant an ALLOW decision stays admissible, or None when it never lapses.

    An AI job that is queued after an ALLOW is re-checked against this value before it
    starts. A permanent matching Rule (or a BLACKLIST policy) means it never lapses; with
    overlapping time-limited Rules the job stays admissible until the last one lapses.
    """
    import drlink_rule_expiry

    if not decision or str(decision.get("result") or "").upper() != "ALLOW":
        return None
    if str(decision.get("mode") or "").lower() != "whitelist":
        return None
    latest = None
    for item in decision.get("matched_rules") or []:
        name = item.get("name") if isinstance(item, dict) else item
        row = plane_db.conn.execute(
            "SELECT expires_at FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (str(name),)
        ).fetchone()
        if row is None:
            continue
        exp = drlink_rule_expiry.row_expires_at(row)
        if exp is None:
            return None
        if latest is None or exp > latest:
            latest = exp
    return latest


def queued_ai_job_authorization_lapse(plane_db, job, context: dict) -> Optional[str]:
    """Why a queued AI job is no longer authorized, or None while the CURRENT policy still allows it.

    The job is evaluated again exactly like a fresh call: same AI Identity, Managed Host, capability
    and operand it was admitted with. Anything unresolvable (Identity or host gone) is a lapse.
    """
    principal = plane_db.conn.execute(
        "SELECT name FROM ai_principals WHERE id = ?", (job["principal_id"],)
    ).fetchone()
    endpoint = plane_db.conn.execute(
        "SELECT name FROM objects WHERE id = ?", (job["endpoint_object_id"],)
    ).fetchone()
    if principal is None or endpoint is None:
        return "AI Identity or Managed Host no longer exists"
    decision = authorize_ai_capability_v24(
        plane_db,
        identity=principal["name"],
        destination=endpoint["name"],
        capability=job["capability"],
        operand=context.get("operand"),
    )
    if str(decision.get("result") or "").upper() == "ALLOW":
        if "references" in context:
            try:
                current_refs = ai_authorization_references(plane_db, decision)
                stored_refs = context.get("references")
                normalize = lambda refs: sorted(
                    (str(item["kind"]), str(item["id"]), int(item["row_version"]))
                    for item in refs
                )
                if not isinstance(stored_refs, list) or normalize(stored_refs) != normalize(current_refs):
                    return "AI authorization references changed while the job was queued"
            except (KeyError, TypeError, ValueError):
                return "AI authorization references are invalid"
        return None
    for name, expires_at in lapsed_ai_rules(plane_db, principal["name"], endpoint["name"]):
        plane_db.record_rule_expiry_observed("ai-access", name, expires_at, commit=False)
    return str(decision.get("reason") or "denied")


def ai_authorization_references(plane_db, decision: dict) -> list[dict]:
    """Capture typed identities/versions used by an admitted delayed AI operation."""
    from drlink_references import capture_references

    principal = decision.get("principal_row")
    endpoint = decision.get("endpoint_row")
    refs = [("access_policy", "ai")]
    from drlink_references import StaleReference
    if principal is None or endpoint is None:
        raise StaleReference("AI authorization identity or endpoint disappeared while the job was queued.")
    refs.append(("ai_identity", principal["id"]))
    refs.append(("network_object", endpoint["id"]))
    try:
        expected_policy_version = int(decision["authorization_policy_row_version"])
    except (KeyError, TypeError, ValueError):
        raise StaleReference("AI authorization policy version is missing.")
    matched_versions = {
        str(item.get("id")): int(item.get("row_version") or 0)
        for item in decision.get("matched_rule_versions") or []
        if isinstance(item, dict)
    }
    matched_names = decision.get("matched_rules")
    if not isinstance(matched_names, list):
        raise StaleReference("AI authorization decision has no complete matched-rule set.")
    if len(matched_versions) != len(matched_names):
        raise StaleReference("AI authorization rule versions are incomplete.")
    for name in matched_names:
        rule = plane_db.conn.execute(
            "SELECT id,row_version,source_identity_id,destination_ref_kind,destination_ref_id,"
            "permission_ref_kind,permission_ref_id FROM ai_policy_rules WHERE name=? COLLATE NOCASE",
            (str(name),),
        ).fetchone()
        if rule is None:
            raise StaleReference("AI Access Rule disappeared while the job was queued.")
        if matched_versions.get(str(rule["id"])) != int(rule["row_version"]):
            from drlink_references import StaleReference
            raise StaleReference("AI Access Rule changed while authorization was being queued.")
        refs.append(("ai_access_rule", rule["id"]))
        if rule["source_identity_id"]:
            refs.append(("ai_identity", rule["source_identity_id"]))
        dest_kind = {"object": "network_object", "group": "network_group"}.get(
            rule["destination_ref_kind"]
        )
        if dest_kind and rule["destination_ref_id"]:
            refs.append((dest_kind, rule["destination_ref_id"]))
        permission_kind = {"permission_object": "permission_object",
                           "permission_group": "permission_group"}.get(rule["permission_ref_kind"])
        if permission_kind and rule["permission_ref_id"]:
            refs.append((permission_kind, rule["permission_ref_id"]))
            if permission_kind == "permission_group":
                refs.extend(
                    ("permission_object", member["permission_object_id"])
                    for member in plane_db.conn.execute(
                        "SELECT permission_object_id FROM permission_group_members WHERE group_id=?",
                        (rule["permission_ref_id"],),
                    )
                )
    captured = capture_references(plane_db.conn, refs)
    expected = {
        ("ai_identity", str(principal["id"])): int(principal["row_version"]),
        ("network_object", str(endpoint["id"])): int(endpoint["row_version"]),
        ("access_policy", "ai"): expected_policy_version,
    }
    for ref in captured:
        version = expected.get((ref["kind"], ref["id"]))
        if version is not None and ref["row_version"] != version:
            from drlink_references import StaleReference
            raise StaleReference("AI authorization context changed while it was being queued.")
    return captured


def lapsed_ai_rules(plane_db, identity: str, destination: str) -> list:
    """Enabled AI Rules of ``identity`` for ``destination`` whose expiry has passed.

    Pure read; returns ``[(rule_name, expires_at), ...]``. Used only to attribute an
    admission denial to an expired Rule for audit; it never changes a decision.
    """
    import drlink_rule_expiry

    principal = plane_db.get_principal(identity)
    if not principal:
        return []
    rows = [
        row
        for row in plane_db.conn.execute("SELECT * FROM ai_policy_rules WHERE enabled = 1 ORDER BY name")
        if row["source_identity_id"] == principal["id"]
        and drlink_rule_expiry.row_expires_at(row) is not None
        and not drlink_rule_expiry.rule_in_effect(row)
    ]
    if not rows:
        return []
    matcher = None if destination == SERVER_SELF_TARGET else _AiDestinationMatcher(plane_db, rows, destination)
    out = []
    for row in rows:
        if destination == SERVER_SELF_TARGET:
            if row["destination_ref_kind"] != "server" or row["destination_ref_id"] != SERVER_SELF_REF_ID:
                continue
        elif row["destination_ref_kind"] == "server" or not matcher.matches(
            row["destination_ref_kind"], row["destination_ref_id"]
        ):
            continue
        out.append((row["name"], drlink_rule_expiry.row_expires_at(row)))
    return out


def _rule_expiry_in_effect(row) -> bool:
    """Admission-time expiry check for one AI Rule row (fail closed)."""
    import drlink_rule_expiry

    return drlink_rule_expiry.rule_in_effect(row)


def _ai_candidate_rule_rows(plane_db, identity_id, destination):
    """Limit Python rule materialization without replacing the matcher.

    Direct Object destinations can be ruled out by their current names.
    SQLite NOCASE is ASCII-only; imported non-ASCII names and selectors
    still reach the Python matcher, as do all group and special selectors.
    This is a read-time candidate filter, not an authorization decision.
    """
    sql = "SELECT r.* FROM ai_policy_rules r WHERE r.enabled=1 AND r.source_identity_id=?"
    args = [identity_id]
    if destination == SERVER_SELF_TARGET:
        sql += " AND r.destination_ref_kind='server' AND r.destination_ref_id=?"
        args.append(SERVER_SELF_REF_ID)
    elif destination.isascii():
        # Keep non-ASCII names (and embedded NULs) for the existing Python
        # Unicode comparison. Do not treat a missing Object as a group.
        sql += (
            " AND r.destination_ref_kind IS NOT 'server'"
            " AND (r.destination_ref_kind IS NOT 'object' OR EXISTS ("
            "SELECT 1 FROM objects o WHERE o.id=r.destination_ref_id"
            " AND (o.name=? COLLATE NOCASE"
            " OR length(CAST(o.name AS BLOB)) != length(o.name))))"
        )
        args.append(destination)
    return plane_db.conn.execute(sql + " ORDER BY r.name", args)


def evaluate_ai_access_v24(
    plane_db,
    *,
    identity: str,
    destination: str,
    permission: str,
    _include_reference_versions: bool = False,
) -> dict:
    # Bind the policy mode and its version to the very same database read.
    policy_row = plane_db.conn.execute(
        "SELECT mode,enforcement,row_version FROM access_policies WHERE plane='ai'"
    ).fetchone()
    pol = {"mode": policy_row["mode"] if policy_row else None,
           "enforcement": (policy_row["enforcement"] or "enabled") if policy_row else "enabled"}
    principal = plane_db.get_principal(identity)
    if not principal:
        result = {
            "mode": pol["mode"],
            "enforcement": pol["enforcement"],
            "matched_rules": [],
            "result": "DENY",
            "plane": "ai",
            "auth": "UNAUTHENTICATED",
        }
        if _include_reference_versions:
            result["policy_row_version"] = int(policy_row["row_version"]) if policy_row else 1
        return result
    # Display name / pending shell alone is never authenticated.
    status = str(principal["credential_status"] or "").lower()
    auth_ok = status in ("verified", "active") and bool(principal["enabled"])
    if not auth_ok:
        result = {
            "mode": pol["mode"],
            "enforcement": pol["enforcement"],
            "matched_rules": [],
            "result": "DENY",
            "plane": "ai",
            "auth": "UNAUTHENTICATED",
        }
        if _include_reference_versions:
            result["policy_row_version"] = int(policy_row["row_version"]) if policy_row else 1
        return result
    wanted_perms = asked_permissions(plane_db, permission)
    matched = []
    # Every call evaluates the current rules. Only reads made for this one
    # evaluation are shared between its rules; nothing is kept for later calls.
    mine = [
        row
        for row in _ai_candidate_rule_rows(plane_db, principal["id"], destination)
        if _rule_expiry_in_effect(row)
    ]
    matcher = None if destination == SERVER_SELF_TARGET else _AiDestinationMatcher(plane_db, mine, destination)
    perms_by_ref: dict = {}
    for row in mine:
        if destination == SERVER_SELF_TARGET:
            # Imported/legacy Network Objects sharing this reserved name must
            # never confer privileges on the local DRLink Server.
            if row["destination_ref_kind"] != "server" or row["destination_ref_id"] != SERVER_SELF_REF_ID:
                continue
        else:
            if row["destination_ref_kind"] == "server" or not matcher.matches(
                row["destination_ref_kind"], row["destination_ref_id"]
            ):
                continue
        perm_key = (row["permission_ref_kind"], row["permission_ref_id"])
        perms = perms_by_ref.get(perm_key)
        if perms is None:
            perms = _ai_rule_permissions(plane_db, row)
            perms_by_ref[perm_key] = perms
        if wanted_perms & perms:
            matched.append(row["name"])
    # AI Access is deny-by-default; authentication is necessary but never sufficient.
    result = effective_policy_result(pol["mode"], pol["enforcement"], bool(matched), plane="ai")
    result = {
        "mode": pol["mode"],
        "enforcement": pol["enforcement"],
        "matched_rules": matched,
        "result": result,
        "plane": "ai",
        "auth": "VERIFIED",
    }
    if _include_reference_versions:
        result["policy_row_version"] = int(policy_row["row_version"]) if policy_row else 1
        result["matched_rule_versions"] = [
            {"id": str(row["id"]), "row_version": int(row["row_version"])}
            for row in mine if row["name"] in matched
        ]
    return result


def list_ai_policy_path_scopes(plane_db, rule_name: str) -> list[str]:
    row = plane_db.conn.execute(
        "SELECT id FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rule_name,)
    ).fetchone()
    if not row:
        return []
    return [
        r["pattern"]
        for r in plane_db.conn.execute(
            "SELECT pattern FROM ai_policy_path_scopes WHERE rule_id = ? ORDER BY pattern COLLATE NOCASE",
            (row["id"],),
        )
    ]


def _normalize_path_scope_patterns(patterns: Optional[list[str]]) -> list[str]:
    from drlink_control_plane import canonical_path_scope

    cleaned: list[str] = []
    seen = set()
    for raw in patterns or []:
        text = str(raw or "").strip()
        if not text or text in ("-", "none"):
            continue
        text = canonical_path_scope(text)
        if text in seen:
            continue
        seen.add(text)
        cleaned.append(text)
    return cleaned


def unusable_path_scopes(plane_db) -> list[tuple[str, str]]:
    """(rule, pattern) stored by a release that did not check patterns; they open nothing."""
    from drlink_control_plane import path_scope_is_canonical

    return [(row["name"], row["pattern"]) for row in plane_db.conn.execute(
        "SELECT r.name, s.pattern FROM ai_policy_path_scopes s JOIN ai_policy_rules r ON r.id = s.rule_id "
        "ORDER BY r.name COLLATE NOCASE, s.pattern") if not path_scope_is_canonical(row["pattern"])]


def _replace_ai_policy_path_scopes(plane_db, rule_id: str, patterns: list[str]) -> list[str]:
    cleaned = _normalize_path_scope_patterns(patterns)
    with plane_db.batch():
        plane_db.conn.execute("DELETE FROM ai_policy_path_scopes WHERE rule_id = ?", (rule_id,))
        for pattern in cleaned:
            plane_db.conn.execute(
                "INSERT INTO ai_policy_path_scopes(rule_id, pattern) VALUES (?, ?)",
                (rule_id, pattern),
            )
        plane_db.conn.execute(
            "UPDATE ai_policy_rules SET row_version = row_version + 1, updated_at = ? WHERE id = ?",
            (utc_now_iso(), rule_id),
        )
    return cleaned


def parse_ai_paths_field(raw: Optional[str]) -> list[str]:
    """Parse public CLI ``paths`` value into a replacement list.

    ``-`` / ``none`` mean explicit clear (replace with no scopes). An empty value is
    refused: it comes from a variable that is not set, and clearing removes a restriction.
    """
    text = str(raw or "").strip()
    if not text:
        raise ControlPlaneError("ERROR:\nThe value of paths is empty.\n\n"
                                "Give the paths, or paths none to clear them.\n\nNo changes were applied.")
    if text.lower() in ("-", "none"):
        return []
    return parse_csv_list(text)


def permission_includes_file_capability(plane_db, permission: str) -> bool:
    try:
        wanted = asked_permissions(plane_db, permission)
    except ControlPlaneError:
        wanted = {str(permission or "").strip().lower()}
    return bool(wanted & FILE_PERMISSIONS)


def _test_ai_access_atomic_v24(
    plane_db,
    *,
    identity: str,
    destination: str,
    permission: str,
    path: Optional[str] = None,
) -> dict:
    """Public AI Access test for one Permission Object or atomic permission."""
    evaluation = evaluate_ai_access_v24(
        plane_db,
        identity=identity,
        destination=destination,
        permission=permission,
    )
    evaluation = dict(evaluation)
    evaluation["path"] = path
    evaluation["path_required"] = False
    if not permission_includes_file_capability(plane_db, permission):
        return evaluation
    if evaluation.get("result") != "ALLOW":
        return evaluation
    if path is None or not str(path).strip():
        evaluation["result"] = "DENY"
        evaluation["path_required"] = True
        evaluation["reason"] = (
            "file permission requires path context; "
            "runtime DENYs without a concrete in-scope path"
        )
        return evaluation
    # Map tested permission atoms to a representative file capability.
    try:
        wanted = asked_permissions(plane_db, permission)
    except ControlPlaneError:
        wanted = {str(permission or "").strip().lower()}
    file_perm = next((p for p in sorted(wanted) if p in FILE_PERMISSIONS), None)
    if not file_perm:
        return evaluation
    caps = PERMISSION_TO_CAPS.get(file_perm) or ()
    if not caps:
        return evaluation
    auth = authorize_ai_capability_v24(
        plane_db,
        identity=identity,
        destination=destination,
        capability=caps[0],
        operand=str(path).strip(),
    )
    evaluation["result"] = str(auth.get("action") or "DENY").upper()
    evaluation["reason"] = auth.get("reason")
    evaluation["matched_rules"] = list(auth.get("matched_rules") or evaluation.get("matched_rules") or [])
    evaluation["patterns"] = list(auth.get("patterns") or [])
    evaluation["auth"] = auth.get("auth") or evaluation.get("auth")
    return evaluation


def macos_link_note(plane, destination: Optional[str], paths) -> str:
    """/etc, /tmp and /var of a macOS host are links; a path through a link is refused there."""
    from drlink_control_db import AGENT_PLATFORM_KEY
    cid = _managed_host_client_id_from_name(plane, destination) if destination else None
    linked = [p for p in paths or () if re.match(r"/(etc|tmp|var)(/|$)", str(p))]
    if not cid or not linked or not plane.conn.execute(
            "SELECT 1 FROM system_meta WHERE key=? AND value='macos'", (AGENT_PLATFORM_KEY + cid,)).fetchone():
        return ""
    return ("Note: on the macOS host %s, /etc, /tmp and /var are links and a path through a link is refused. "
            "In the Rule and in requests use %s.\n" % (destination, ", ".join("/private" + str(p) for p in linked)))


def internet_rule_shared_address_note(plane, name: str) -> str:
    """Why a new Rule does not match yet: a Managed Host that it does not name has the address of one that it names."""
    from drlink_control_plane import SHARED_ADDRESS_NEXT, shared_address_text

    rule = plane.conn.execute(
        "SELECT id FROM policy_rules WHERE plane='internet' AND name=? COLLATE NOCASE", (name,)).fetchone()
    named = {} if rule is None else {
        obj["id"]: obj["name"] for ref in plane.conn.execute(
            "SELECT ref_kind, ref_id FROM rule_sources WHERE rule_id=?", (rule["id"],)).fetchall()
        for obj in plane._ref_members(ref["ref_kind"], ref["ref_id"]) if obj["type"] == "managed_endpoint"}
    for address in sorted({a["address"] for host in named.values() for a in plane.endpoint_addresses(host)}):
        there = plane.managed_hosts_at(address)
        if set(there) & set(named) and set(there) - set(named):
            return ("Note: this Rule does not allow anything from there yet. %s, so the proxy cannot tell them apart.\n"
                    "%s.\n" % (shared_address_text(address, there.values()), SHARED_ADDRESS_NEXT))
    return ""


def ai_rule_macos_link_note(plane, name: str) -> str:
    row = plane.conn.execute("SELECT r.id, o.name AS destination FROM ai_policy_rules r JOIN objects o "
                             "ON o.id=r.destination_ref_id WHERE r.name=? COLLATE NOCASE", (name,)).fetchone()
    return macos_link_note(plane, row["destination"], _path_scopes_for_rules(plane, [row])) if row else ""


def test_ai_access_v24(
    plane_db,
    *,
    identity: str,
    destination: str,
    permission: str,
    path: Optional[str] = None,
) -> dict:
    """Public ``test ai-access`` decision, path-aware for file permissions.

    One permission keeps evaluate_ai_access_v24() semantics. Permission Objects
    and Groups with several expand to atomic permissions and aggregate:
    top-level ALLOW only when every atomic member allows. File members retain
    Finding-AA path-aware fail-closed behavior.
    """
    base = str(permission or "").strip().lower() in PERMISSIONS
    pobj = None if base else get_permission_object(plane_db, permission)
    pgrp = None if base else get_permission_group(plane_db, permission)
    if pobj is not None and pgrp is not None:
        raise ControlPlaneError(
            _ambiguous_public_name_error(permission, "Permission Object", "Permission Group")
        )
    atoms = expand_permissions_ordered(plane_db, permission) if pgrp is not None or pobj is not None else []
    if pgrp is not None or len(atoms) > 1:
        if not atoms:
            raise ControlPlaneError(
                cli_error("Permission Group '%s' has no members." % permission)
            )
        member_results: list[dict] = []
        matched_union: list[str] = []
        matched_seen = set()
        mode = None
        enforcement = None
        auth = None
        path_required_any = False
        patterns: list[str] = []
        for atom in atoms:
            one = _test_ai_access_atomic_v24(
                plane_db,
                identity=identity,
                destination=destination,
                permission=atom,
                path=path,
            )
            if mode is None:
                mode = one.get("mode")
                enforcement = one.get("enforcement")
                auth = one.get("auth")
            if one.get("path_required"):
                path_required_any = True
            for rule in list(one.get("matched_rules") or []):
                key = str(rule).lower()
                if key in matched_seen:
                    continue
                matched_seen.add(key)
                matched_union.append(rule)
            for pattern in list(one.get("patterns") or []):
                if pattern not in patterns:
                    patterns.append(pattern)
            member_results.append(
                {
                    "permission": atom,
                    "result": one.get("result"),
                    "matched_rules": list(one.get("matched_rules") or []),
                    "path_required": bool(one.get("path_required")),
                    "reason": one.get("reason"),
                }
            )
        aggregate, mixed = _aggregate_group_test_result(member_results)
        out = {
            "mode": mode,
            "enforcement": enforcement,
            "matched_rules": matched_union,
            "result": aggregate,
            "plane": "ai",
            "auth": auth,
            "path": path,
            "path_required": path_required_any and aggregate != "ALLOW",
            "member_results": member_results,
            "group_test": True,
            "mixed": mixed,
            "patterns": patterns,
        }
        denied = [one for one in member_results if str(one["result"] or "DENY").upper() != "ALLOW"]
        if denied and all(one["path_required"] for one in denied):
            out["reason"] = (
                "file permission requires path context; "
                "runtime DENYs without a concrete in-scope path"
            )
        elif mixed:
            out["reason"] = (
                "mixed permission group member outcomes; aggregate DENY "
                "(ALLOW only when every atomic permission allows)"
            )
        return out

    return _test_ai_access_atomic_v24(
        plane_db,
        identity=identity,
        destination=destination,
        permission=permission,
        path=path,
    )


def _matched_ai_rule_rows(plane_db, matched_names: list[str]) -> list:
    rows = []
    for name in matched_names:
        row = plane_db.conn.execute(
            "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if row:
            rows.append(row)
    return rows


def _path_scopes_for_rules(plane_db, rule_rows) -> list[str]:
    patterns: list[str] = []
    seen = set()
    for row in rule_rows:
        for item in plane_db.conn.execute(
            "SELECT pattern FROM ai_policy_path_scopes WHERE rule_id = ? ORDER BY pattern COLLATE NOCASE",
            (row["id"],),
        ):
            text = str(item["pattern"] or "").strip()
            # Linux distinguishes /srv/App from /srv/app.
            if not text or text in seen:
                continue
            seen.add(text)
            patterns.append(text)
    return patterns


def legacy_execution_rule_fingerprint(plane_db, row) -> str:
    """Freeze the actual previously approved Server rule, not just its name/ID."""
    import hashlib
    payload = {
        "id": row["id"], "source": row["source_identity_id"],
        "destination": [row["destination_ref_kind"], row["destination_ref_id"]],
        "permission": [row["permission_ref_kind"], row["permission_ref_id"]],
        "capabilities": sorted(_ai_rule_permissions(plane_db, row)),
        "paths": _path_scopes_for_rules(plane_db, [row]),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def snapshot_legacy_server_execution_rules(plane_db) -> dict[str, str]:
    """Snapshot only previously effective unbound Server rules for local migration."""
    conn = plane_db.conn
    owned = not conn.in_transaction
    if owned:
        conn.execute("BEGIN")
    try:
        rows = conn.execute(
            "SELECT * FROM ai_policy_rules WHERE destination_ref_kind='server' "
            "AND destination_ref_id=? AND execution_json IS NULL ORDER BY id",
            (SERVER_SELF_REF_ID,)).fetchall()
        if len(rows) > 256:
            raise ControlPlaneError("Too many legacy rules for automatic migration; review explicit bindings locally")
        policy = get_access_policy(plane_db, "ai")
        policy_enabled = effective_policy_result(policy["mode"], policy["enforcement"], True, plane="ai") == "ALLOW"
        result = {}
        for row in rows:
            identity = conn.execute("SELECT enabled, credential_status FROM ai_principals WHERE id=?",
                                    (row["source_identity_id"],)).fetchone()
            effective = (policy_enabled and bool(row["enabled"]) and identity is not None and bool(identity["enabled"])
                         and str(identity["credential_status"]).lower() in ("verified", "active"))
            result[row["id"]] = legacy_execution_rule_fingerprint(plane_db, row) if effective else ""
        return result
    finally:
        if owned:
            conn.execute("ROLLBACK")


def resolve_ai_execution_grant(
    plane_db, *, identity: str, destination: str, capability: str,
    local_accounts, run_as: Optional[str] = None, operand: Optional[str] = None,
    legacy_account: Optional[str] = None, rule_id: Optional[str] = None,
    validate_operand=None, reader_account: Optional[str] = None,
    legacy_rule_ids=None, principal_id: Optional[str] = None, approved_profile=None,
) -> dict:
    """Resolve identity, permission, account and scope from one SQLite snapshot."""
    conn = plane_db.conn
    owned = not conn.in_transaction
    if owned:
        conn.execute("BEGIN")
    try:
        if principal_id is not None:
            principal = plane_db.get_principal(identity)
            if principal is None or principal["id"] != principal_id:
                return {"action":"DENY", "reason_code":"AI_IDENTITY_CHANGED", "account":None,
                        "accounts":[], "patterns":[], "winner":None}
        return _resolve_ai_execution_grant(
            plane_db, identity=identity, destination=destination, capability=capability,
            local_accounts=local_accounts, run_as=run_as, operand=operand,
            legacy_account=legacy_account, rule_id=rule_id, validate_operand=validate_operand,
            reader_account=reader_account, legacy_rule_ids=legacy_rule_ids, approved_profile=approved_profile)
    finally:
        if owned:
            conn.execute("ROLLBACK")


def _resolve_ai_execution_grant(
    plane_db, *, identity: str, destination: str, capability: str,
    local_accounts, run_as: Optional[str] = None, operand: Optional[str] = None,
    legacy_account: Optional[str] = None, rule_id: Optional[str] = None,
    validate_operand=None, reader_account: Optional[str] = None,
    legacy_rule_ids=None, approved_profile=None,
) -> dict:
    """Resolve a complete capability/account/path grant; no cross-rule union.

    local_accounts and legacy_account originate from the target executor, never
    MCP arguments. legacy_account may only represent a previously approved
    singleton. An omitted command operand is discovery, not permission to skip
    the final cwd check at launch. Files always need a concrete path.
    """
    from drlink_control_plane import FILE_CAPABILITIES, path_allowed, windows_path_allowed, posix_execution_path_allowed
    def deny(code, choices=()):
        return {"action": "DENY", "reason_code": code, "account": None,
                "accounts": sorted(set(choices)), "patterns": [], "winner": None}
    permission = CAP_TO_PERMISSION.get(capability)
    if (not permission or capability in ("list_hosts", "get_host")
            or (capability == "get_system_info" and approved_profile is None)):
        return deny("UNSUPPORTED_CAPABILITY")
    evaluation = evaluate_ai_access_v24(plane_db, identity=identity, destination=destination,
                                      permission=permission)
    if evaluation["result"] != "ALLOW":
        return deny("AI_ACCESS_DENIED")
    local = set(local_accounts)
    if approved_profile is not None:
        try:
            approved_profile = normalize_approved_execution_profile(approved_profile)
        except ControlPlaneError:
            return deny("INVALID_EXECUTION_PROFILE")
        local &= set(approved_profile['accounts'])
    elif destination != SERVER_SELF_TARGET:
        # This is the UEI resolver, not the historical unbound Agent dispatch.
        # An account list by itself is not approved remote identity evidence.
        return deny("EXECUTION_PROFILE_REQUIRED")
    matcher = path_allowed
    if destination != SERVER_SELF_TARGET:
        endpoint = plane_db.get_object(destination)
        client = plane_db.client_for_endpoint(endpoint["id"]) if endpoint is not None else None
        if approved_profile is not None:
            if client is None or ("ai_executor_platform" in client.keys() and client["ai_executor_platform"] == "windows"):
                return deny("UNSUPPORTED_EXECUTION_PROFILE_PLATFORM")
            matcher = posix_execution_path_allowed
        elif client is not None and "ai_executor_platform" in client.keys() and client["ai_executor_platform"] == "windows":
            matcher = windows_path_allowed
    grants = []
    for row in _matched_ai_rule_rows(plane_db, evaluation["matched_rules"]):
        if rule_id is not None and row["id"] != rule_id:
            continue
        try:
            if approved_profile is not None:
                raw = row['execution_json']
                binding = _parse_uei_execution_binding(raw) if raw is not None else None
            else:
                binding = ai_rule_execution(row)
                if binding=={"mode":"host-default"}:
                    continue
        except (ControlPlaneError, ValueError, TypeError):
            continue
        readonly = _ai_rule_permissions(plane_db, row) <= {"host-info", "process-read", "file-read"}
        if approved_profile is not None:
            # The approved-profile contract never treats a missing binding or
            # legacy reader/administrator as permission. Resolve only this rule.
            if binding is None and row['execution_carried']:
                binding = {'mode':'host-default'}
            if binding is None:
                continue
            if binding == {'mode':'host-default'}:
                default = approved_profile['default']
                if approved_profile['accounts'][default]['administrative']:
                    continue
                binding = {'default':default,'accounts':[default]}
            if readonly:
                default = binding['default']
                if (len(binding['accounts']) != 1 or default not in approved_profile['accounts']
                        or approved_profile['accounts'][default]['administrative']):
                    continue
            # Do not fall through to the legacy reader or singleton mapping.
        else:
            migrated_rule = legacy_rule_ids is not None and row["id"] in legacy_rule_ids
            legacy_grant = (binding is None and legacy_account is not None and
                            (legacy_rule_ids is None or (migrated_rule and
                             legacy_rule_ids[row["id"]] == legacy_execution_rule_fingerprint(plane_db, row))))
            if legacy_grant:
                if readonly and (reader_account is None or reader_account != legacy_account):
                    continue
                binding = {"default": legacy_account, "accounts": [legacy_account]}
            elif migrated_rule and binding is None:
                # A changed legacy rule must be explicitly rebound, never switch
                # to a new reader or default merely because the old grant is stale.
                continue
            elif readonly:
                if reader_account is None or (binding is not None and reader_account not in binding["accounts"]):
                    continue
                binding = {"default": reader_account, "accounts": [reader_account]}
            elif binding is None:
                continue
        eligible = set(binding["accounts"]) & local
        patterns = _path_scopes_for_rules(plane_db, [row])
        selected = run_as if run_as is not None else binding["default"]
        if selected not in eligible:
            continue
        if capability in FILE_CAPABILITIES and not operand:
            continue
        if capability in FILE_CAPABILITIES or capability == "exec":
            if not patterns:
                continue
            if approved_profile is not None:
                # Local roots and rule paths are conjunctive. For remote POSIX
                # the central check is lexical; native target validates actual
                # paths and account again before use. No server realpath of
                # a remote directory; omitted cwd means approved default cwd.
                def allows(name):
                    spec = approved_profile['accounts'][name]
                    value = spec['cwd'] if operand is None and capability == 'exec' else operand
                    ceiling = [root.rstrip('/')+'/**' for root in spec['roots']]
                    if not posix_execution_path_allowed(value, ceiling):
                        return False
                    if not matcher(value, patterns):
                        return False
                    return validate_operand is None or validate_operand(name, patterns, value)
                eligible = {name for name in eligible if allows(name)}
                if selected not in eligible:
                    continue
            elif validate_operand is not None:
                if not validate_operand(selected, patterns, operand):
                    continue
            elif operand is not None and not matcher(operand, patterns):
                continue
        grants.append((selected, row, patterns, eligible))
    if not grants:
        return deny("NO_COMPLETE_EXECUTION_GRANT")
    defaults = {g[0] for g in grants}
    if len(defaults) != 1:
        return deny("AMBIGUOUS_DEFAULT", defaults)
    # Same account and operand may match multiple complete rules. Use exactly
    # one deterministic grant, recording the rule that actually authorizes it.
    account, row, patterns, _ = grants[0]
    result = {"action": "ALLOW", "reason_code": "ALLOWED", "account": account,
              "accounts": sorted(set().union(*(g[3] for g in grants))),
              "patterns": patterns, "winner": {"id": row["id"], "name": row["name"],
                                                  "row_version": row["row_version"]}}
    if approved_profile is not None:
        # Internal grant evidence; never expose in discovery or tool output.
        spec = approved_profile['accounts'][account]
        result['execution_identity'] = {'generation':approved_profile['generation'],
            'account_digest':hashlib.sha256(json.dumps(spec,sort_keys=True,separators=(',',':'),
                                                     ensure_ascii=True).encode('ascii')).hexdigest()}
    return result


def authorize_ai_capability_v24(
    plane_db,
    *,
    identity: str,
    destination: str,
    capability: str,
    operand: Optional[str] = None,
) -> dict:
    """Single canonical AI authorization decision for MCP / execution / audit.

    Uses the same evaluate_ai_access_v24() semantics as public ``test ai-access``,
    then applies fail-closed canonical path-scope checks for file capabilities.
    Legacy ``ai_access_rules`` / ``ai_path_scopes`` are never consulted.
    """
    from drlink_control_plane import (
        AI_CAPABILITIES, FILE_CAPABILITIES, path_allowed, remote_path_allowed, windows_path_allowed)

    cap = str(capability or "").strip()
    principal = plane_db.get_principal(identity)
    endpoint = plane_db.get_object(destination) if destination else None

    def _decision(
        *,
        action: str,
        evaluation: dict,
        reason: str,
        winner=None,
        patterns: Optional[list[str]] = None,
        path_ok: bool = True,
        permission: Optional[str] = None,
    ) -> dict:
        return {
            "principal": identity,
            "identity": identity,
            "endpoint": destination,
            "destination": destination,
            "capability": cap,
            "permission": permission,
            "operand": operand,
            "action": action,
            "result": action,
            "mode": evaluation.get("mode"),
            "enforcement": evaluation.get("enforcement"),
            "matched_rules": list(evaluation.get("matched_rules") or []),
            "winner": winner,
            "patterns": list(patterns or []),
            "reason": reason,
            "plane": "ai",
            "auth": evaluation.get("auth"),
            "principal_row": principal,
            "endpoint_row": endpoint,
            "authorization_policy_row_version": int(evaluation.get("policy_row_version") or 1),
            "exec_timeout": None,
            "path_ok": path_ok,
            "implicit": winner is None and action == "DENY",
            "evaluation": evaluation,
        }

    if cap not in AI_CAPABILITIES:
        empty = {
            "mode": None,
            "enforcement": "enabled",
            "matched_rules": [],
            "result": "DENY",
            "plane": "ai",
            "auth": "UNAUTHENTICATED",
        }
        return _decision(
            action="DENY",
            evaluation=empty,
            reason="unknown capability",
            path_ok=False,
        )

    permission = CAP_TO_PERMISSION.get(cap)
    if not permission:
        empty = {
            "mode": None,
            "enforcement": "enabled",
            "matched_rules": [],
            "result": "DENY",
            "plane": "ai",
            "auth": "UNAUTHENTICATED",
        }
        return _decision(
            action="DENY",
            evaluation=empty,
            reason="unknown capability",
            path_ok=False,
        )

    evaluation = evaluate_ai_access_v24(
        plane_db,
        identity=identity,
        destination=destination,
        permission=permission,
        _include_reference_versions=True,
    )
    matched_rows = _matched_ai_rule_rows(plane_db, evaluation.get("matched_rules") or [])
    if cap not in ("get_system_info", "list_hosts", "get_host"):
        # Old executors cannot enforce explicit account selection. Do not
        # interpret a bound rule as a grant to their singleton OS account.
        original_count = len(matched_rows)
        matched_rows = [row for row in matched_rows if row["execution_json"] is None]
        if original_count != len(matched_rows):
            evaluation = dict(evaluation, matched_rules=[row["name"] for row in matched_rows],
                              matched_rule_versions=[
                                  item for item in evaluation.get("matched_rule_versions") or []
                                  if any(str(row["id"]) == str(item.get("id")) for row in matched_rows)
                              ],
                              result=evaluation["result"] if matched_rows else "DENY")

    patterns = _path_scopes_for_rules(plane_db, matched_rows)
    winner = None
    rule_timeout_caps = [r["job_timeout_seconds"] for r in matched_rows
                         if r["job_timeout_seconds"] is not None]
    invalid_rule_timeout_cap = any(
        type(value) is not int or not 1 <= value <= 86400
        for value in rule_timeout_caps
    )
    if invalid_rule_timeout_cap:
        # Persisted rule state is operator policy. A malformed cap must never
        # be cast, ignored, or converted into an uncapped managed job.
        evaluation = dict(evaluation, result="DENY")
    if matched_rows:
        row = matched_rows[0]
        winner = {
            "id": row["id"],
            "name": row["name"],
            "paths": list(patterns),
            "action": evaluation["result"],
            "job_timeout_seconds": (
                min(rule_timeout_caps)
                if rule_timeout_caps and not invalid_rule_timeout_cap else None
            ),
            "job_timeout_rules": [r["name"] for r in matched_rows
                                  if r["job_timeout_seconds"] is not None],
        }

    action = str(evaluation.get("result") or "DENY").upper()
    if evaluation.get("auth") == "UNAUTHENTICATED":
        reason = "unknown, disabled or unverified AI Identity"
    elif action == "ALLOW" and matched_rows:
        reason = "AI Access rule %s" % matched_rows[0]["name"]
    elif action == "ALLOW":
        mode = evaluation.get("mode")
        if mode is None:
            reason = "No AI Access policy configured"
        elif str(evaluation.get("enforcement") or "").lower() == "disabled":
            reason = "AI Access enforcement disabled"
        else:
            reason = "AI Access policy ALLOW"
    elif invalid_rule_timeout_cap:
        reason = "invalid job timeout cap in AI Access rule %s" % matched_rows[0]["name"]
    elif matched_rows:
        reason = "AI Access rule %s" % matched_rows[0]["name"]
    else:
        reason = "implicit DENY"

    path_ok = True
    # A signed Agent claim selects the native path dialect; it cannot grant
    # any access. Only a path of the Server itself is looked up in its file system.
    path_match = path_allowed
    if cap in FILE_CAPABILITIES and endpoint is not None and destination != SERVER_SELF_TARGET:
        path_match = remote_path_allowed
        client = plane_db.client_for_endpoint(endpoint["id"])
        if client is not None and "ai_executor_platform" in client.keys() and client["ai_executor_platform"] == "windows":
            path_match = windows_path_allowed
    if action == "ALLOW" and cap in FILE_CAPABILITIES:
        # File capabilities must not become unrestricted filesystem access.
        # Public v2.4 binds scopes via the paths field; missing scopes DENY.
        if not patterns:
            action = "DENY"
            path_ok = False
            reason = "file capability has no canonical path scope"
            if winner is not None:
                winner = dict(winner)
                winner["action"] = "DENY"
        elif not operand:
            action = "DENY"
            path_ok = False
            reason = "file capability requires a path operand"
        elif not path_match(str(operand), patterns):
            action = "DENY"
            path_ok = False
            reason = "path is outside allowed scope"

    decision = _decision(
        action=action,
        evaluation=evaluation,
        reason=reason,
        winner=winner,
        patterns=patterns if action == "ALLOW" else [],
        path_ok=path_ok,
        permission=permission,
    )
    # Keep the immutable identity/version read by this authorization alongside
    # its display name. Snapshot capture refuses a same-name replacement race.
    decision["matched_rule_versions"] = list(evaluation.get("matched_rule_versions") or [])
    return decision


# ---------------------------------------------------------------------------
# Remote Service (Agent)
# ---------------------------------------------------------------------------


def detect_server_reachable(plane_db=None, root: Optional[str] = None) -> bool:
    """Real Agent→Server reachability for Remote Service operations.

    Production path probes the configured Server management/control endpoint.
    Local SQLite health is never treated as Server reachability.

    Tests may force the value with DRLINK_SERVER_REACHABLE=0|1 (fault injection
    only). Marker files under the Agent root remain supported for lab isolation.
    """
    forced = os.environ.get("DRLINK_SERVER_REACHABLE")
    if forced is not None:
        return str(forced).strip().lower() in ("1", "yes", "y", "true", "online")
    marker_root = root
    if marker_root is None and plane_db is not None:
        marker_root = getattr(plane_db, "root", None)
    if marker_root:
        offline = Path(marker_root) / "var" / "lib" / "drlink" / "agent-server-offline"
        if offline.exists():
            return False
        online = Path(marker_root) / "var" / "lib" / "drlink" / "agent-server-online"
        if online.exists():
            return True
    endpoint = load_agent_server_endpoint(marker_root)
    if endpoint is None:
        return False
    host, port = endpoint
    # A configured customer proxy is mandatory for every Agent->Server probe.
    # Read the store from the repair-path module so status remains available
    # when the optional Agent proxy CLI module is damaged.
    try:
        import drlink_install_transport as install_transport
        proxy = install_transport.load_customer_proxy(marker_root)
        if proxy is not None:
            import drlink_agent_proxy as agent_proxy
            return agent_proxy.connect_tunnel(proxy, host, int(port), timeout=0.75) == 200
    except Exception:
        return False
    return _probe_tcp(host, port, timeout=0.75)


def sync_agent_catalog_from_server(plane_db, server_plane=None, *, root: Optional[str] = None) -> int:
    """Synchronize Agent local catalog from the Server.

    Prefer the live authenticated management path. The optional ``server_plane``
    argument remains for unit fault-injection only (same-process injection).
    """
    import drlink_mgmt_sync as mgmt

    if mgmt.use_live_mgmt_path(root or getattr(plane_db, "root", None)):
        catalog = mgmt.fetch_server_catalog(root or getattr(plane_db, "root", None))
        return mgmt.apply_catalog_to_agent(plane_db, catalog)
    if server_plane is None:
        return 0
    now = utc_now_iso()
    count = 0
    with plane_db.batch():
        for obj in server_plane.list_objects():
            if obj["type"] not in ("host", "network", "fqdn", "managed_endpoint"):
                continue
            values = server_plane._object_values(obj["id"])
            payload_obj = {
                "name": obj["name"],
                "type": obj["type"],
                "values": values,
                "origin": obj.get("origin"),
                "generation": int(obj.get("row_version") or 1),
                "id": obj["id"],
            }
            if obj["type"] == "managed_endpoint":
                cid = obj.get("client_id")
                if not cid:
                    link = server_plane.conn.execute(
                        "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                        (obj["id"],),
                    ).fetchone()
                    cid = link["client_id"] if link else None
                if cid:
                    payload_obj["client_id"] = cid
            payload = json.dumps(payload_obj, sort_keys=True)
            plane_db.conn.execute(
                "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?, ?, ?, ?)",
                ("network-object", obj["name"], payload, now),
            )
            count += 1
        for sobj in server_plane.conn.execute("SELECT id, name, type, port, row_version FROM service_objects"):
            payload = json.dumps(
                {
                    "name": sobj["name"],
                    "type": sobj["type"],
                    "port": int(sobj["port"]),
                    "generation": int(sobj["row_version"] or 1),
                    "id": sobj["id"],
                    "pool_class": "fixed-tcp" if sobj["type"] == "fixed-tcp" else "normal",
                },
                sort_keys=True,
            )
            plane_db.conn.execute(
                "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?, ?, ?, ?)",
                ("service-object", sobj["name"], payload, now),
            )
            count += 1
    _commit_if_autonomous(plane_db)
    return count


def _catalog_payload(plane_db, kind: str, name: str) -> Optional[dict]:
    row = plane_db.conn.execute(
        "SELECT payload FROM agent_object_catalog WHERE kind = ? AND name = ? COLLATE NOCASE",
        (kind, name),
    ).fetchone()
    if not row:
        return None
    try:
        data = json.loads(row["payload"])
    except (TypeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _row_get(row, key: str, default=None):
    if row is None:
        return default
    try:
        keys = row.keys()
    except Exception:
        keys = ()
    if key in keys:
        val = row[key]
        return default if val is None else val
    if isinstance(row, dict):
        return row.get(key, default)
    return default


def _managed_host_client_id_from_name(plane_db, name: str) -> Optional[str]:
    """Resolve a public Managed Host name/label to immutable client_id once."""
    token = str(name or "").strip()
    if not token:
        return None
    obj = plane_db.get_object(token) if hasattr(plane_db, "get_object") else None
    if obj and _row_get(obj, "type") == "managed_endpoint":
        cid = _row_get(obj, "client_id")
        if cid:
            return str(cid)
        try:
            link = plane_db.conn.execute(
                "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                (obj["id"],),
            ).fetchone()
        except sqlite3.Error:
            link = None
        if link and link["client_id"]:
            return str(link["client_id"])
    catalog = _catalog_payload(plane_db, "network-object", token)
    if catalog and str(catalog.get("type") or "").lower() == "managed_endpoint":
        cid = catalog.get("client_id")
        if cid:
            return str(cid)
    host_catalog = _catalog_payload(plane_db, "managed-host", token)
    if host_catalog and host_catalog.get("id"):
        return str(host_catalog["id"])
    # Catalog may be keyed by current label while we only have client rows locally.
    try:
        client = plane_db.get_client(token) if hasattr(plane_db, "get_client") else None
    except Exception:
        client = None
    if client is not None:
        return str(client["id"])
    return None


def _managed_host_inventory_by_client_id(plane_db, client_id: str) -> Optional[dict]:
    """Authoritative or catalog inventory for a bound Managed Host client_id."""
    cid = str(client_id or "").strip()
    if not cid:
        return None
    # Prefer live Server/Agent control-plane inventory.
    try:
        row = plane_db.conn.execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()
    except sqlite3.Error:
        row = None
    if row is not None:
        ep = plane_db.conn.execute(
            "SELECT o.name, o.id AS object_id FROM objects o "
            "JOIN managed_endpoints e ON e.object_id = o.id WHERE e.client_id = ?",
            (cid,),
        ).fetchone()
        addresses: list[str] = []
        if ep is not None and hasattr(plane_db, "endpoint_addresses"):
            try:
                addresses = [
                    str(a.get("address") or a)
                    for a in (plane_db.endpoint_addresses(ep["name"]) or [])
                    if (a.get("address") if isinstance(a, dict) else a)
                ]
            except Exception:
                addresses = []
        if not addresses and ep is not None:
            addresses = [str(v) for v in plane_db._object_values(ep["object_id"]) if v]
        return {
            "id": cid,
            "name": (ep["name"] if ep else None) or row["label"] or row["hostname"] or cid,
            "hostname": row["hostname"] or "",
            "label": row["label"] or "",
            "status": row["status"],
            "connected": bool(row["connected"]),
            "trust_status": row["trust_status"] if "trust_status" in row.keys() else None,
            "addresses": addresses,
            "source": "inventory",
        }
    # Fall back to synchronized Agent catalog keyed by client id or public name.
    for kind in ("managed-host", "network-object"):
        for crow in plane_db.conn.execute(
            "SELECT name, payload FROM agent_object_catalog WHERE kind = ?", (kind,)
        ):
            try:
                payload = json.loads(crow["payload"] or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue
            if str(payload.get("id") or "").strip() != cid and str(payload.get("client_id") or "").strip() != cid:
                continue
            values = [str(v) for v in (payload.get("values") or payload.get("addresses") or []) if v not in (None, "")]
            return {
                "id": cid,
                "name": payload.get("name") or crow["name"],
                "hostname": payload.get("hostname") or (values[0] if values else ""),
                "label": payload.get("name") or crow["name"],
                "status": payload.get("status"),
                "connected": bool(payload.get("connected")) if payload.get("connected") is not None else True,
                "trust_status": payload.get("trust_status"),
                "addresses": values,
                "source": "catalog",
            }
    return None


def _shares_address_with(plane_db, inventory, root=None) -> Optional[str]:
    """Why the observed address of another Managed Host cannot lead to it from this Agent.

    The Server knows a Managed Host by the address it connects from. Two hosts behind one
    router have the same: there it is the router that answers, or something else behind it.
    """
    own_id = str(load_agent_identity(root or getattr(plane_db, "root", None)).get("machine_id") or "").strip()
    if not own_id or not inventory or str(inventory.get("id") or "") == own_id:
        return None
    first = next((str(a).strip() for a in inventory.get("addresses") or [] if str(a or "").strip()), None)
    own = _managed_host_inventory_by_client_id(plane_db, own_id) if first else None
    if own is None or first not in [str(a).strip() for a in own.get("addresses") or []]:
        return None
    return ("Managed Host '%s' and this Agent reach the Server from the same address, %s, so it does not lead to that "
            "host. Use a Network Object with its address in your own network as destination." % (inventory.get("name"), first))


def _runtime_target_for_managed_host(inventory: dict, unreachable: Optional[str] = None) -> tuple[Optional[str], Optional[str]]:
    """Return (target_host, degraded_reason) from bound Managed Host inventory."""
    if unreachable:
        return None, unreachable
    if not inventory:
        return None, "Bound Managed Host destination is missing or invalid."
    trust = str(inventory.get("trust_status") or "").lower()
    if trust in ("revoked", "untrusted", "denied"):
        return None, "Bound Managed Host destination is revoked or untrusted."
    status = str(inventory.get("status") or "").lower()
    if status in ("retired", "removed", "deleted"):
        return None, "Bound Managed Host destination is retired."
    addresses = [str(a).strip() for a in (inventory.get("addresses") or []) if str(a or "").strip()]
    hostname = str(inventory.get("hostname") or "").strip()
    if addresses:
        return addresses[0], None
    if hostname:
        return hostname, None
    return None, (
        "Bound Managed Host '%s' has no usable hostname or address."
        % (inventory.get("name") or inventory.get("id") or "destination")
    )


def _destination_dependency_status(
    plane_db,
    destination: str,
    *,
    root: Optional[str] = None,
    destination_client_id: Optional[str] = None,
    identity: Optional[dict] = None,
) -> Optional[str]:
    """Return a DEGRADED reason if destination dependency is missing/changed; else None."""
    if identity is None:
        identity = load_agent_identity(root or getattr(plane_db, "root", None))
    self_id = str(identity.get("machine_id") or "").strip()
    bound = str(destination_client_id or "").strip()
    if bound:
        # Offline-created this-host/self persists the local Agent machine_id as
        # destination_client_id. That is a valid self destination and must not
        # require external Managed Host inventory before reconnect can allocate.
        if self_id and bound == self_id:
            return None
        inventory = _managed_host_inventory_by_client_id(plane_db, bound)
        if inventory is None:
            return (
                "Bound Managed Host destination (client_id=%s) is missing or invalid after reconnect."
                % bound[:12]
            )
        _target, reason = _runtime_target_for_managed_host(inventory, _shares_address_with(plane_db, inventory, root))
        return reason
    dest = str(destination or "").strip()
    if not dest:
        return "Remote Service destination is missing after reconnect."
    if dest.lower() in ("this-host", "this_host", "self"):
        return None
    host_name = identity.get("hostname") or identity.get("label") or ""
    if host_name and dest.lower() == host_name.lower():
        return None
    obj = plane_db.get_object(dest) if hasattr(plane_db, "get_object") else None
    catalog = _catalog_payload(plane_db, "network-object", dest)
    host_catalog = _catalog_payload(plane_db, "managed-host", dest)
    if obj is None and catalog is None and host_catalog is None:
        return (
            "Required Network Object / Managed Host destination '%s' is missing or invalid after reconnect."
            % dest
        )
    if catalog:
        ctype = str(catalog.get("type") or "").lower()
        if ctype == "network":
            return (
                "Required destination '%s' is a CIDR Network Object and is not a valid single target after reconnect."
                % dest
            )
        values = catalog.get("values")
        if isinstance(values, list) and len(values) == 0:
            return (
                "Required Network Object / Managed Host destination '%s' has no address values after reconnect."
                % dest
            )
    if obj is not None and _row_get(obj, "type") == "network":
        return (
            "Required destination '%s' is a CIDR Network Object and is not a valid single target after reconnect."
            % dest
        )
    return None


def _service_dependency_status(plane_db, svc_name: str) -> Optional[str]:
    sobj = get_service_object(plane_db, svc_name)
    catalog = _catalog_payload(plane_db, "service-object", svc_name)
    if not sobj and not catalog:
        return "Required Service Object '%s' is missing or invalid after reconnect." % svc_name
    # Prefer synchronized Server catalog when present (authoritative after reconnect).
    meta = catalog if catalog is not None else sobj
    stype = str(meta.get("type") if isinstance(meta, dict) else meta["type"]).lower()
    if stype == "udp":
        return (
            "Required Service Object '%s' uses UDP; Remote Service supports TCP and Fixed TCP only."
            % svc_name
        )
    try:
        port = int(meta.get("port") if isinstance(meta, dict) else meta["port"])
    except (TypeError, ValueError, KeyError):
        return "Required Service Object '%s' is missing a valid port after reconnect." % svc_name
    if port < 1 or port > 65535:
        return "Required Service Object '%s' has an invalid port after reconnect." % svc_name
    return None


_SERVICE_DEPENDENCY_REASON_PREFIX = "Required Service Object "


def _is_recorded_dependency_orphan(row, dependency_reason) -> bool:
    """True when the row already carries the fail-closed state for its Service Object or destination.

    S-025-F1: after `system restore` an Agent-owned Remote Service can outlive its
    Service Object (an orphan). The Agent keeps the row DEGRADED/unverified with
    the dependency reason and never deletes or retargets it. Once that state is
    recorded it is stable: re-running a full reconciliation cannot change it, but
    it would re-apply every sibling and make the Server record a new revision on
    every heartbeat.
    """
    return bool(
        dependency_reason
        and not row["pending_allocation"]
        and str(row["status"] or "").upper() == "DEGRADED"
        and not int(_row_get(row, "runtime_verified") or 0)
        and str(row["reason"] or "") == dependency_reason
    )


def _is_stale_service_dependency_orphan(row, service_reason) -> bool:
    """A recorded Service Object orphan whose Service Object is valid again."""
    return bool(
        not service_reason
        and str(row["status"] or "").upper() == "DEGRADED"
        and not int(_row_get(row, "runtime_verified") or 0)
        and str(row["reason"] or "").startswith(_SERVICE_DEPENDENCY_REASON_PREFIX)
    )


def managed_host_address_notice(plane, destination: Optional[str], root=None) -> str:
    """Where connections go when another Managed Host is the destination; empty for every other one."""
    cid = _managed_host_client_id_from_name(plane, destination) if destination else None
    own = str(load_agent_identity(root or getattr(plane, "root", None)).get("machine_id") or "").strip()
    if not cid or cid == own:
        return ""
    inventory = _managed_host_inventory_by_client_id(plane, cid)
    address, _reason = _runtime_target_for_managed_host(inventory, _shares_address_with(plane, inventory, root))
    if not address:
        return ""  # it is not connected, and its status says why
    return ("Connections go to %s, the address the Server sees Managed Host '%s' at. If this Agent does not reach the "
            "host there, use a Network Object with its address in your own network." % (address, destination))


def _transition_agent_remote_service(plane_db, name: str, status: str, reason: str,
                                     updates: Optional[dict] = None,
                                     expected: Optional[dict] = None) -> bool:
    """Move an Agent Remote Service through the shared state registry."""
    owns = not plane_db.conn.in_transaction
    if owns:
        plane_db.conn.execute("BEGIN IMMEDIATE")
    try:
        row = plane_db.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)
        ).fetchone()
        if row is None or any(
            key not in row.keys() or
            (str(row[key] or "").casefold() != str(value).casefold()
             if key == "service_object" else
             row[key] not in value if isinstance(value, (tuple, list, set)) else row[key] != value)
            for key, value in (expected or {}).items()
        ):
            if owns:
                plane_db.conn.execute("COMMIT")
            return False
        _transitions.transition(
            plane_db.conn, "agent_remote_services", name,
            frm=str(row["status"] or "").upper(), frm_reason=str(row["reason"] or ""),
            to=status, reason=reason, updates=updates or {})
        if owns:
            plane_db.conn.execute("COMMIT")
    except Exception:
        if owns and plane_db.conn.in_transaction:
            plane_db.conn.execute("ROLLBACK")
        raise
    return True


def _mark_dependency_degraded(plane_db, row, reason: str) -> bool:
    """Record a fail-closed dependency state; return False when nothing changed."""
    if (str(row["status"] or "").upper() == "DEGRADED"
            and not int(_row_get(row, "runtime_verified") or 0)
            and str(row["reason"] or "") == reason):
        return False
    return _transition_agent_remote_service(
        plane_db, row["name"], "DEGRADED", reason,
        updates={"runtime_verified": 0, "updated_at": utc_now_iso()})


def _push_agent_remote_service_status(
    plane_db, *, root: Optional[str] = None, names: Optional[list] = None,
    require_ack: bool = False,
) -> int:
    """Tell the Server the Agent's effective Remote Service status. Never allocates.

    The authenticated Server response is the endpoint-ownership authority. Agent
    local canonical fields are reconciled from that response. ``require_ack`` is
    used at a lifecycle promotion boundary: if a live management path exists,
    local HEALTHY must not be published after the Server projection cannot be
    confirmed.
    """
    try:
        import drlink_mgmt_sync as mgmt
    except Exception:
        if require_ack:
            raise
        return 0
    target_root = root or getattr(plane_db, "root", None)
    try:
        if not mgmt.use_live_mgmt_path(target_root):
            return 0
    except Exception:
        if require_ack:
            raise
        return 0
    items = []
    # A delayed signed status response must not roll back a newer Agent
    # generation written by the CLI or lifecycle worker while I/O was in flight.
    # Compare the complete original row, not updated_at (which is second-granular).
    sent_row_snapshots = {}
    rows = plane_db.conn.execute("SELECT * FROM agent_remote_services WHERE delete_pending = 0")
    for row in rows:
        if names is not None and row["name"] not in names:
            continue
        sent_row_snapshots[str(row["name"]).lower()] = tuple(row)
        status = str(row["status"] or "DEGRADED").upper()
        if status not in ("HEALTHY", "DEGRADED", "DISABLED"):
            status = "DEGRADED"
        items.append(
            {
                "name": row["name"],
                "status": status,
                "reason": str(row["reason"] or ""),
                # runtime_verified must come from a real verification event column,
                # never from persisted HEALTHY status text alone.
                "runtime_verified": bool(_row_get(row, "runtime_verified")) and status == "HEALTHY",
                "endpoint_port": row["endpoint_port"],
            }
        )
    if not items:
        return 0
    try:
        result = mgmt.report_remote_service_status_on_server(root=target_root, services=items)
    except Exception:
        # Status projection is idempotent operational state. Transport stacks do
        # not always classify a response-loss race as MgmtAmbiguousWriteError,
        # so retry the identical projection once for any failed response. The
        # retry is bounded and cannot allocate or change desired configuration.
        try:
            result = mgmt.report_remote_service_status_on_server(
                root=target_root, services=items
            )
        except Exception:
            if require_ack:
                raise
            return 0
    return _reconcile_agent_from_server_status(
        plane_db, result, expected_rows=sent_row_snapshots
    )


def _signed_lan_seed_destination(plane_db, row, item: dict) -> Optional[str]:
    """Recover a legacy self-bound bootstrap seed only from a signed Server ACK.

    The Agent's historical client-state can contain 127.0.0.1 for a LAN seed.
    A signed object catalog alone cannot tell which service uses that address.
    Require the per-service Server publication, its exact port, and an exact
    matching signed Network + Service Object; never guess a LAN destination.
    Explicit operator edits clear enrollment_seed and cannot be overwritten.
    """
    if not bool(row["enrollment_seed"]) or row["delete_pending"]:
        return None
    target = item.get("authoritative_target")
    if not isinstance(target, dict) or target.get("mode") != "routed":
        return None
    if target.get("destination_client_id") not in (None, ""):
        return None
    host = str(target.get("host") or "").strip()
    name = str(target.get("destination") or "").strip()
    if not host or not name or enrolled_target_object_name(host) != name:
        return None
    if str(row["destination"] or "").casefold() == name.casefold():
        return None
    identity = load_agent_identity(getattr(plane_db, "root", None))
    self_id = str(identity.get("machine_id") or "")
    self_name = str(identity.get("hostname") or identity.get("label") or "").casefold()
    if str(row["destination"] or "").casefold() not in (
        "this-host", "this_host", "self", self_name
    ):
        return None
    if str(row["destination_client_id"] or "") not in ("", self_id):
        return None
    try:
        public_port = int(item.get("endpoint_port") or 0)
        service_port = int(target.get("port") or 0)
    except (TypeError, ValueError):
        return None
    if (public_port < 1 or public_port != int(row["endpoint_port"] or 0)
            or row["pending_allocation"] or service_port < 1 or service_port > 65535):
        return None
    service_name = str(target.get("service") or "").strip()
    if service_name.casefold() != str(row["service_object"] or "").casefold():
        return None
    # Catalog is the authenticated, fresh Server object snapshot. A hostile
    # or stale ACK that does not agree with it must not change desired state.
    catalog = _catalog_payload(plane_db, "network-object", name)
    svc_catalog = _catalog_payload(plane_db, "service-object", service_name)
    if not catalog or not svc_catalog or catalog.get("type") not in ("host", "fqdn"):
        return None
    vals = catalog.get("values")
    if not isinstance(vals, list) or len(vals) != 1:
        return None
    if str(vals[0]).strip().casefold() != host.casefold():
        return None
    try:
        if int(svc_catalog.get("port")) != service_port:
            return None
    except (TypeError, ValueError):
        return None
    return name


def _reconcile_agent_from_server_status(
    plane_db, result: dict, *, expected_rows: Optional[dict] = None,
) -> int:
    """Converge Agent endpoint projection from an authenticated Server reply.

    If expected_rows is supplied, do not apply a delayed ACK to a row that a
    concurrent, independently authenticated operation has since changed.
    The next synchronization reconciles that current generation normally.
    """
    if not isinstance(result, dict):
        return 0
    items = result.get("services") or result.get("updated") or []
    if not isinstance(items, list):
        return 0
    changed = 0
    now = utc_now_iso()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        row = plane_db.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE AND delete_pending = 0",
            (name,),
        ).fetchone()
        if row is None:
            continue
        if expected_rows is not None and tuple(row) != expected_rows.get(name.lower()):
            # ACK predates the current row; never overwrite its newer
            # status, verification bit, endpoint or pending-allocation state.
            continue
        # This is a signed management response, not an Agent-inferred alias.
        # Correct only provenance-marked bootstrap rows, and first demote any
        # stale HEALTHY generation before a fresh routed runtime activation.
        corrected_destination = _signed_lan_seed_destination(plane_db, row, item)
        assignments = []
        values = []
        if corrected_destination:
            assignments.extend(("destination = ?", "destination_client_id = NULL",
                                "status = ?", "runtime_verified = 0", "reason = ?"))
            values.extend((corrected_destination,
                           "DISABLED" if not row["enabled"] else "DEGRADED",
                           "Reverify corrected legacy LAN bootstrap target against Server."))
        if "endpoint_port" in item:
            raw = item.get("endpoint_port")
            if raw is None or raw == "":
                new_port = None
            else:
                try:
                    new_port = int(raw)
                except (TypeError, ValueError):
                    continue
            if row["endpoint_port"] != new_port:
                assignments.append("endpoint_port = ?")
                values.append(new_port)
            if new_port is None:
                new_pending = 1
            elif "pending_allocation" in item:
                try:
                    new_pending = 1 if int(item.get("pending_allocation") or 0) else 0
                except (TypeError, ValueError):
                    new_pending = 0
            else:
                new_pending = 0
            if int(row["pending_allocation"] or 0) != int(new_pending):
                assignments.append("pending_allocation = ?")
                values.append(int(new_pending))
        if not corrected_destination and "status" in item:
            status = str(item.get("status") or "").strip().upper()
            if status in ("HEALTHY", "DEGRADED", "DISABLED"):
                if str(row["status"] or "") != status:
                    assignments.append("status = ?")
                    values.append(status)
                # Verification is independent of a status *text* change.
                # A validated Server ACK can confirm the generation of an
                # already-HEALTHY row; Server refusal/revoke clears stale
                # verification even if the status string did not change.
                want_verified = 1 if status == "HEALTHY" and bool(item.get("runtime_verified")) else 0
                if int(_row_get(row, "runtime_verified") or 0) != want_verified:
                    assignments.append("runtime_verified = ?")
                    values.append(want_verified)
        if not corrected_destination and "reason" in item:
            reason = str(item.get("reason") or "")
            if str(row["reason"] or "") != reason:
                assignments.append("reason = ?")
                values.append(reason)
        if not assignments:
            continue
        assignments.append("updated_at = ?")
        values.append(now)
        values.append(name)
        guarded = ""
        if corrected_destination:
            # Do not clobber an operator edit racing the delayed status ACK.
            guarded = (" AND enrollment_seed=1 AND destination=? "
                       "AND destination_client_id IS ? AND service_object=? "
                       "AND endpoint_port=?")
            values.extend((row["destination"], row["destination_client_id"],
                           row["service_object"], row["endpoint_port"]))
        with plane_db.batch():
            cursor = plane_db.conn.execute(
                "UPDATE agent_remote_services SET %s WHERE name = ? COLLATE NOCASE%s"
                % (", ".join(assignments), guarded),
                tuple(values),
            )
        changed += int(cursor.rowcount or 0)
    if changed and not getattr(plane_db, "_batch_mode", False):
        _commit_if_autonomous(plane_db)
    return changed


def _brief_error(exc) -> str:
    """The first statement of an error, for a status line."""
    text = str(exc).strip()
    if text.startswith("ERROR:"):
        text = text[6:].strip()
    return text.split("\n\n")[0].strip() or type(exc).__name__


def _collect_degraded_remote_services(plane_db) -> list[dict]:
    """Public Agent synchronization cannot claim a runtime-unverified PASS.

    The authenticated Server ACK can preserve HEALTHY status text while
    explicitly clearing runtime_verified. That state is intentionally shown
    as DEGRADED in Agent views. Include it in synchronize outcome without
    granting verification or mutating the authoritative Agent/Server state.
    """
    rows = []
    for row in plane_db.conn.execute(
        "SELECT name, status, reason, runtime_verified FROM agent_remote_services "
        "WHERE delete_pending = 1 OR (enabled = 1 "
        "AND (upper(status) = 'DEGRADED' "
        "OR (upper(status) = 'HEALTHY' AND runtime_verified = 0))) "
        "ORDER BY name"
    ):
        reason = str(row["reason"] or "").strip()
        if not reason and str(row["status"] or "").upper() == "HEALTHY":
            reason = (
                "Runtime generation verification is pending; the Server "
                "acknowledged the service without a verified active proxy."
            )
        rows.append({"name": row["name"], "reason": reason})
    return rows


def agent_synchronize_preview(plane_db) -> dict:
    """Read-only counts of what an explicit `system synchronize` is about to touch.
    Returns {} when the Agent state cannot be read; the preview is advisory only."""
    try:
        conn = plane_db.conn
        pending_allocations = conn.execute(
            "SELECT COUNT(*) FROM agent_remote_services WHERE delete_pending = 0 AND pending_allocation = 1"
        ).fetchone()[0]
        pending_deletes = conn.execute(
            "SELECT COUNT(*) FROM agent_remote_services WHERE delete_pending = 1"
        ).fetchone()[0]
        in_use = conn.execute(
            "SELECT COUNT(*) FROM agent_remote_services WHERE delete_pending = 0 AND pending_allocation = 0 AND enabled = 1"
        ).fetchone()[0]
    except Exception:
        return {}
    return {
        "pending_allocations": int(pending_allocations),
        "pending_deletes": int(pending_deletes),
        "in_use": int(in_use),
    }


def format_synchronize_preview(preview: dict) -> str:
    if not preview:
        return ""
    allocations = int(preview.get("pending_allocations", 0))
    deletes = int(preview.get("pending_deletes", 0))
    in_use = int(preview.get("in_use", 0))
    lines = ["Before applying: system synchronize"]
    if allocations or deletes:
        lines.append("  Pending endpoint allocations : %d" % allocations)
        lines.append("  Earlier requested deletes    : %d (removed from this Agent Host now)" % deletes)
    else:
        lines.append("  No pending allocations or deletes are recorded.")
    lines.append("  Remote Services in use       : %d" % in_use)
    lines.append("  Activation may interrupt active connections of Remote Services that need re-activation.")
    lines.append("  Review first (read-only): show remote-services")
    return "\n".join(lines) + "\n\n"


def format_synchronize_result(result: dict) -> str:
    status = str(result.get("status") or "SYNCHRONIZED").upper()
    affected = list(result.get("affected") or [])
    if status == "OFFLINE":
        return "Synchronization OFFLINE. DRLink Server is currently unreachable.\n"
    if status != "DEGRADED":
        message="Synchronization %s (%s Remote Service(s) updated).\n" % (
            status,result.get("updated", 0))
        if result.get("retained_port_retirement"):
            message+="Legacy Port retirement retained (not live): %s.\n" % ", ".join(result["retained_port_retirement"])
        return message
    lines = ["Synchronization DEGRADED.", ""]
    if affected:
        lines.append("Affected:")
        for item in affected:
            reason = str(item.get("reason") or "").strip() or "Requires operator attention."
            lines.append("  %s — %s" % (item.get("name"), reason))
        lines.append("")
    runtime_error = str(result.get("runtime_error") or "").strip()
    if runtime_error and not affected:
        lines.append(runtime_error)
        lines.append("")
    first = (affected[0].get("name") if affected else "") or ""
    if first:
        lines.extend(["Use:", "  show remote-service %s" % first])
    else:
        lines.extend(["Use:", "  show remote-services"])
    return "\n".join(lines) + "\n"


def _invalidate_agent_remote_service_runtime_verification(plane_db) -> int:
    """Clear persisted Agent runtime_verified before a fresh runtime apply.

    Reconnect/synchronize and runtime restart must not replay a prior verification
    bit to the Server via the pre-apply status push.
    """
    now = utc_now_iso()
    with plane_db.batch():
        cur = plane_db.conn.execute(
            "UPDATE agent_remote_services SET runtime_verified = 0, updated_at = ? "
            "WHERE delete_pending = 0 AND runtime_verified != 0",
            (now,),
        )
    return int(cur.rowcount or 0)


def _demote_agent_runtime_for_reverification(plane_db, *, unverified_only: bool = False) -> int:
    """Commit fail-closed Agent state before any full-sync Server demotion.

    A full lifecycle reconciliation can take long enough for public readers to
    observe each surface independently. Never let the authoritative Server be
    downgraded to runtime-unverified while the committed Agent row still says
    HEALTHY. Already-DEGRADED dependency rows keep their more specific reason.
    ``unverified_only`` leaves the services alone whose verification still holds.
    """
    now = utc_now_iso()
    rows = plane_db.conn.execute(
        "SELECT name,status,reason FROM agent_remote_services WHERE delete_pending=0 "
        "AND enabled=1 AND endpoint_port IS NOT NULL AND pending_allocation=0 "
        "AND " + ("upper(status)='HEALTHY' AND runtime_verified=0" if unverified_only
                  else "(upper(status)='HEALTHY' OR runtime_verified != 0)")
    ).fetchall()
    with plane_db.batch():
        for row in rows:
            _transition_agent_remote_service(
                plane_db, row["name"], "DEGRADED", "Runtime activation pending.",
                updates={"runtime_verified": 0, "updated_at": now})
    return len(rows)


def _agent_runtime_live_verified(plane_db, *, root: Optional[str] = None) -> bool:
    """True only when an explicit synchronize would take nothing away from a verified service.

    Every Remote Service that is persisted HEALTHY/runtime_verified must be free of
    dependency or desired-runtime drift, and still pass the LIVE per-service proof
    (rendered proxy present, current systemd/connection-epoch readiness). Persisted
    HEALTHY alone never qualifies. A service that claims nothing (it waits for its Port,
    is DISABLED, or is DEGRADED and unverified) is reconciled without an effect on the
    others: a runtime that really changes still demotes all of them first. Tombstones
    make this False, as does a disabled service whose dependency is gone.
    """
    import drlink_v24_runtime as runtime

    if plane_db.conn.execute(
        "SELECT 1 FROM agent_remote_services WHERE delete_pending = 1 LIMIT 1"
    ).fetchone():
        return False
    saw_enabled = False
    for row in list(plane_db.conn.execute(
        "SELECT * FROM agent_remote_services WHERE delete_pending = 0"
    )):
        status = str(row["status"] or "").upper()
        if not row["enabled"]:
            # A disabled row can still need one guarded state transition (for example a
            # vanished dependency), which only the full reconciliation evaluates in the
            # right order. Never hold in that case.
            if (status != "DISABLED" or row["runtime_verified"]
                    or _service_dependency_status(plane_db, row["service_object"])
                    or _destination_dependency_status(
                        plane_db, row["destination"], root=root,
                        destination_client_id=_row_get(row, "destination_client_id"))
                    or runtime.desired_runtime_drift(plane_db, row["name"], root=root)):
                return False
            continue
        if status != "HEALTHY" and not row["runtime_verified"]:
            continue  # it claims nothing: it is retried without an effect on the verified ones
        if (row["pending_allocation"] or row["endpoint_port"] is None
                or status != "HEALTHY" or not row["runtime_verified"]):
            return False
        if _service_dependency_status(plane_db, row["service_object"]):
            return False
        if _destination_dependency_status(
            plane_db, row["destination"], root=root,
            destination_client_id=_row_get(row, "destination_client_id"),
        ):
            return False
        if runtime.desired_runtime_drift(plane_db, row["name"], root=root):
            return False
        live_status, _live_reason = runtime.verified_remote_service_status(
            plane_db, row["name"], root=root)
        if live_status != "HEALTHY":
            return False
        saw_enabled = True
    return saw_enabled


def invalidate_runtime_verification_for_restart(*, root: Optional[str] = None) -> dict:
    """Public restart / service-start boundary for Remote Service verification.

    Clears local runtime_verified, demotes persisted HEALTHY rows so a status
    push cannot keep Server HEALTHY, and reports the unverified state when a
    live management path exists. Safe to call from ``system restart`` and from
    Agent unit ExecStartPre before frpc comes up.
    """
    from drlink_control_plane import ControlPlane

    target_root = root
    if target_root is None or str(target_root).strip() in ("", "/"):
        plane = ControlPlane(None)
        target_root = getattr(plane, "root", None)
    else:
        plane = ControlPlane(target_root)
    try:
        ensure_v2_schema(plane.conn)
        cleared = _invalidate_agent_remote_service_runtime_verification(plane)
        now = utc_now_iso()
        demoted = _demote_agent_runtime_for_reverification(plane)
        pushed = 0
        try:
            pushed = _push_agent_remote_service_status(plane, root=target_root)
        except Exception:
            pushed = 0
        return {
            "cleared": int(cleared),
            "demoted": int(demoted),
            "pushed": int(pushed),
        }
    finally:
        close = getattr(plane, "close", None)
        if callable(close):
            close()


def _managed_remote_service_definition(plane, client_id: str, name: str) -> Optional[dict]:
    """The Port service of this name as its Agent has it; one that is published by hostname is none."""
    row = plane.conn.execute(
        "SELECT s.name,s.enabled,s.public_port,s.public_hostname,m.destination_name,o.name AS service "
        "FROM published_services s LEFT JOIN remote_service_meta m ON m.service_id=s.id "
        "LEFT JOIN service_objects o ON o.id=m.service_object_id "
        "WHERE s.client_id=? AND s.name=? COLLATE NOCASE AND s.released=0 AND s.publication_mode='port'",
        (client_id, name),
    ).fetchone()
    if row is None:
        return None
    result = {"destination": row["destination_name"], "service": row["service"],
              "enabled": bool(row["enabled"]), "endpoint_port": row["public_port"]}
    if row["public_hostname"]:
        result["public_hostname"] = row["public_hostname"]
    return result


def _managed_remote_service_duplicate(plane, client_id: str, name: str, destination: str,
                                      service: str, destination_client_id: str = "") -> Optional[str]:
    """Name of another Remote Service on this host that already owns destination+service.

    A bound destination is compared by Managed Host id, so aliases such as
    ``this-host`` match the stored destination name.
    """
    row = plane.conn.execute(
        "SELECT s.name FROM published_services s "
        "JOIN remote_service_meta m ON m.service_id=s.id "
        "JOIN service_objects o ON o.id=m.service_object_id "
        "WHERE s.client_id=? AND s.released=0 AND s.name != ? COLLATE NOCASE "
        "AND o.name=? COLLATE NOCASE "
        "AND (m.destination_name=? COLLATE NOCASE OR (?!='' AND m.destination_client_id=?)) LIMIT 1",
        (client_id, name, service, destination, destination_client_id or "", destination_client_id or ""),
    ).fetchone()
    return row["name"] if row else None


def _pending_remote_service_duplicate(plane, client_id: str, name: str, destination: str,
                                      service: str, destination_client_id: str = "") -> Optional[str]:
    """Name of another PENDING request that already claims destination+service."""
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target

    for row in plane.conn.execute(
        "SELECT name, desired_json FROM managed_remote_service_requests "
        "WHERE client_id=? AND status='PENDING' AND operation='set' AND name != ? COLLATE NOCASE",
        (client_id, name),
    ):
        other = json.loads(row["desired_json"])
        if str(other.get("service") or "").lower() != service.lower():
            continue
        if str(other.get("destination") or "").lower() == destination.lower():
            return row["name"]
        if destination_client_id:
            try:
                bound = resolve_authoritative_remote_target(
                    plane, destination=other.get("destination"), owner_client_id=client_id,
                    service_name=other.get("service")).get("destination_client_id") or ""
            except ControlPlaneError:
                bound = ""
            if bound == destination_client_id:
                return row["name"]
    return None


def _duplicate_remote_service_message(host: str, destination: str, service: str, existing: str) -> str:
    return (
        "ERROR:\nA Remote Service already exists for:\n\n"
        "  Destination : %s\n"
        "  Service     : %s\n\n"
        "Existing Remote Service:\n  %s\n\n"
        "Edit the existing service, or remove it first:\n"
        "  unset managed-host %s remote-service %s\n\n"
        "No changes were applied." % (destination, service, existing, host, existing)
    )


def managed_remote_service_failure_explanation(plane, client_id: str, request: dict) -> Optional[str]:
    """One-line operator explanation for a FAILED Server-managed request."""
    if request.get("status") != "FAILED":
        return None
    reason = request.get("reason") or ""
    name = request.get("name") or ""
    if reason == "CONFLICT":
        return "The Remote Service or a referenced object changed after this request was queued. Review it, then set it again."
    if reason == "INTERRUPTED":
        return "The Agent stopped before applying this request. Set it again."
    if reason == "SUPERSEDED":
        return "A newer Remote Service request superseded this previously reported result."
    if reason == "ACTIVATION_PENDING":
        return ("The Agent saved this request but could not activate it yet. "
                "The Agent keeps retrying; check: show managed-host %s remote-services" % client_id)
    if reason == "PUBLICATION_MISMATCH":
        return ("The Agent reported this request as applied, but the Server's published definition does not "
                "match it, so it is not marked applied. Review it with: show managed-host %s remote-services, "
                "then set it again." % client_id)
    if reason == "EXPIRED":
        return ("The Agent did not connect for %d days, so this request was not sent. Set it again."
                % MANAGED_REQUEST_LIFETIME.days)
    if reason == "RESTORED":
        return "The Server was restored from a backup before this request completed. Set it again."
    if reason == "CANCELLED":
        return "The Server operator cancelled this request before the Agent applied it."
    if reason == "CANCEL_AFTER_EFFECT":
        return ("The Agent reported cancellation after a Server publication change. "
                "Verify the Remote Service and reconcile its runtime before retrying.")
    desired = request.get("desired") or {}
    destination, service = desired.get("destination"), desired.get("service")
    if request.get("operation") == "set" and destination and service:
        try:
            from drlink_upgrade_reconcile import resolve_authoritative_remote_target
            bound = resolve_authoritative_remote_target(
                plane, destination=destination, owner_client_id=client_id,
                service_name=service).get("destination_client_id") or ""
        except ControlPlaneError:
            bound = ""
        existing = _managed_remote_service_duplicate(plane, client_id, name, destination, service, bound)
        if existing:
            return ("Destination '%s' + Service '%s' is already used by Remote Service '%s'. "
                    "Edit that service, or run: unset managed-host %s remote-service %s"
                    % (destination, service, existing, client_id, existing))
    return ("The Agent rejected this request. On the Agent, run: show remote-service %s" % name)


# move_v1: gives a Port back that does not come up, so that a hostname service is alone on its name again.
MANAGED_REQUEST_CAPABILITIES = ("ack_v1", "cancel_v1", "epoch_v1", "hostname_v1", "move_v1")


def managed_request_capabilities(plane, client_id: str) -> list[str]:
    row = plane.conn.execute(
        "SELECT capabilities_json FROM managed_remote_service_agent_capabilities WHERE client_id=?",
        (client_id,)).fetchone()
    return json.loads(row[0]) if row else []


def record_managed_request_capabilities(plane, client_id: str, advertised) -> list[str]:
    """Record last authenticated protocol advertisement, never an authorization grant."""
    if (not isinstance(advertised, list) or len(advertised) > 32
            or any(not isinstance(c, str) or len(c) > 64 for c in advertised)):
        raise ControlPlaneError("Invalid Remote Service protocol capabilities.")
    negotiated = [c for c in MANAGED_REQUEST_CAPABILITIES if c in advertised]
    if managed_request_capabilities(plane, client_id) == negotiated:
        return negotiated

    def writer():
        if managed_request_capabilities(plane, client_id) == negotiated:
            raise NoOpMutation("Remote Service capabilities unchanged")
        plane.conn.execute(
            "INSERT INTO managed_remote_service_agent_capabilities(client_id,capabilities_json) "
            "VALUES(?,?) ON CONFLICT(client_id) DO UPDATE SET capabilities_json=excluded.capabilities_json",
            (client_id, json.dumps(negotiated)))
        return {"entity": {"type": "managed-host", "id": client_id},
                "operation": "protocol-observed", "after": ",".join(negotiated) or "legacy"}

    try:
        plane.operate("mgmt remote-service capabilities", "Observe Agent protocol support", writer)
    except NoOpMutation:
        pass
    return negotiated


# A request that waits longer than this for a disconnected Agent no longer says what the operator wants now.
MANAGED_REQUEST_LIFETIME = timedelta(days=7)
_KEPT_FINISHED_REQUESTS = 100


def _managed_request_expired(row) -> bool:
    if row["status"] != "PENDING" or row["delivered_at"]:
        return False
    created = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - created > MANAGED_REQUEST_LIFETIME


def _expire_managed_requests(plane, client_id: str) -> list[str]:
    """End the requests that never left the Server in time, and forget old finished ones."""
    ended = []
    with plane.batch():
        for row in plane.conn.execute(
                "SELECT id,status,delivered_at,created_at FROM managed_remote_service_requests "
                "WHERE client_id=? AND status='PENDING' AND delivered_at IS NULL", (client_id,)).fetchall():
            if _managed_request_expired(row):
                _transitions.transition(plane.conn, "managed_remote_service_requests", row["id"],
                                        frm="PENDING", to="FAILED", reason="EXPIRED", client_id=client_id)
                ended.append(row["id"])
        plane.conn.execute(
            "DELETE FROM managed_remote_service_requests WHERE client_id=? AND status!='PENDING' "
            "AND reason!='ACTIVATION_PENDING' AND rowid NOT IN (SELECT rowid FROM managed_remote_service_requests "
            "WHERE client_id=? AND status!='PENDING' ORDER BY rowid DESC LIMIT ?)",
            (client_id, client_id, _KEPT_FINISHED_REQUESTS))
    return ended


def managed_remote_service_requests(plane, client_id: str, *, pending_only: bool = False) -> list[dict]:
    if pending_only:
        rows = plane.conn.execute(
            "SELECT * FROM managed_remote_service_requests WHERE client_id=? AND status='PENDING' "
            "ORDER BY rowid LIMIT 8", (client_id,))
    else:
        rows = plane.conn.execute(
            "SELECT * FROM managed_remote_service_requests WHERE client_id=? AND (status='PENDING' "
            "OR rowid IN (SELECT rowid FROM managed_remote_service_requests WHERE client_id=? "
            "AND status!='PENDING' ORDER BY rowid DESC LIMIT 100)) ORDER BY rowid DESC",
            (client_id, client_id))
    from drlink_web_publication import opening
    moves = {record["request"] for record in opening(plane).values()}
    return [{"id": r["id"], "client_id": r["client_id"], "name": r["name"],
             "operation": r["operation"], "desired": json.loads(r["desired_json"]),
             "expected": json.loads(r["expected_json"]), "move": r["id"] in moves,
             "status": "FAILED" if _managed_request_expired(r) else r["status"],
             "reason": "EXPIRED" if _managed_request_expired(r) else r["reason"], "created_at": r["created_at"],
             "completed_at": r["completed_at"], "delivered": bool(r["delivered_at"]),
             "cancel_requested": bool(r["cancel_requested_at"])} for r in rows]


_SERVER_EPOCH_DDL = ("CREATE TABLE IF NOT EXISTS server_epoch ("
                     "id INTEGER PRIMARY KEY CHECK(id = 1), epoch TEXT NOT NULL)")


def current_server_epoch(plane) -> str:
    """The epoch of this Server database lifetime (created on first use)."""
    try:
        row = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    except sqlite3.OperationalError:
        row = None  # a database restored from a backup that predates the table
    if row is not None:
        return str(row[0])

    def write():
        plane.conn.execute(_SERVER_EPOCH_DDL)
        plane.conn.execute("INSERT OR IGNORE INTO server_epoch(id, epoch) VALUES(1, ?)",
                           (secrets.token_hex(8),))
        return {"entity": {"type": "server-epoch", "id": "1"}, "operation": "epoch-init",
                "after": "epoch created"}

    plane.operate("server epoch", "Create the Server epoch", write)
    return str(plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0])


def rotate_server_epoch(plane) -> str:
    """Start a new epoch; a restore calls this so earlier request ids cannot be mistaken for new ones."""
    token = secrets.token_hex(8)

    def write():
        plane.conn.execute(_SERVER_EPOCH_DDL)
        plane.conn.execute("INSERT OR REPLACE INTO server_epoch(id, epoch) VALUES(1, ?)", (token,))
        return {"entity": {"type": "server-epoch", "id": "1"}, "operation": "epoch-rotate",
                "after": "epoch rotated"}

    plane.operate("restore", "Rotate the Server epoch", write)
    return token


def deliver_pending_remote_service_requests(plane, client_id: str) -> list[dict]:
    """Hand the pending requests to the Agent and record that they left the Server.

    A delivered request may already be applying, so it can no longer be cancel-completed
    (owner decision O1); the Agent also sees `cancel_requested` before it starts.
    """
    current_server_epoch(plane)
    requests = []

    def write():
        epoch = current_server_epoch(plane)
        invalid = _expire_managed_requests(plane, client_id)
        for request in managed_remote_service_requests(plane, client_id, pending_only=True):
            # Only a provably undelivered request may be terminalized without Agent evidence.
            # For delivered requests the publication boundary still fences stale dependencies.
            if not request["delivered"]:
                row = plane.conn.execute(
                    "SELECT ref_versions FROM managed_remote_service_requests WHERE id=?",
                    (request["id"],)).fetchone()
                valid = (_managed_remote_service_definition(plane, client_id, request["name"])
                         == request["expected"])
                if valid and request["operation"] == "set" and row["ref_versions"] is not None:
                    try:
                        valid = managed_request_reference_versions(plane, client_id, request["desired"]) == json.loads(row["ref_versions"])
                    except ControlPlaneError:
                        valid = False
                if not valid:
                    _transitions.transition(plane.conn, "managed_remote_service_requests", request["id"],
                                            frm="PENDING", to="FAILED", reason="CONFLICT", client_id=client_id)
                    invalid.append(request["id"])
                    continue
            requests.append(dict(request, epoch=epoch))
        fresh = [r for r in requests if not r["delivered"]]
        if not fresh and not invalid:
            raise NoOpMutation("No new Remote Service deliveries")
        now = utc_now_iso()
        for request in fresh:
            marked = plane.conn.execute(
                "UPDATE managed_remote_service_requests SET delivered_at=? "
                "WHERE id=? AND status='PENDING' AND delivered_at IS NULL",
                (now, request["id"])).rowcount
            if marked != 1:
                raise _transitions.TransitionLost("Remote Service request changed during delivery.")
            request["delivered"] = True
        return {"entity": {"type": "managed-remote-service-request",
                           "id": ",".join([r["id"] for r in fresh] + invalid)},
                "operation": "deliver", "after": "%d request(s) delivered; %d rejected before delivery" %
                (len(fresh), len(invalid))}

    try:
        plane.operate("mgmt remote-service request delivery", "Deliver Remote Service requests", write)
    except NoOpMutation:
        pass
    return requests


_UNREVIEWED_REMOTE_SERVICE = object()


def pending_web_managed_record(plane, client_id, name):
    row = plane.conn.execute(
        "SELECT s.*,m.destination_name,o.name AS object_name,e.epoch "
        "FROM published_services s LEFT JOIN remote_service_meta m ON m.service_id=s.id "
        "LEFT JOIN service_objects o ON o.id=m.service_object_id "
        "JOIN server_epoch e ON e.id=1 WHERE s.client_id=? AND s.name=? COLLATE NOCASE "
        "AND s.released=0 AND s.publication_mode='fqdn'", (client_id,name)).fetchone()
    if row is None:
        return None
    return {"id":row["id"],"name":row["name"],"generation":int(row["row_version"]),
            "server_epoch":row["epoch"],"public_hostname":row["public_hostname"],
            "destination":row["destination_name"],"service":row["object_name"],
            **json.loads(row["publication_intent_json"])}


_FQDN_FIRST_KEYS = frozenset({"destination", "service", "enabled"})
# A hostname or Web field on a new Web service says how to publish it by
# hostname. It is not a reason to publish it on a Port.
_FQDN_FIRST_WEB_KEYS = frozenset({"hostname", "application", "public-scheme", "tls", "origin-host", "origin-tls-name",
                                  "origin-trust"})


def fqdn_first_fields_eligible(fields) -> bool:
    """A new-service request that leaves the publication to its Service Object.

    An explicit ``publication`` or ``hostname none`` decides otherwise, and a
    request without service and enabled keeps the ordinary error path.
    """
    keys = set(fields)
    return ("publication" not in keys and {"service", "enabled"} <= keys
            and keys <= _FQDN_FIRST_KEYS | _FQDN_FIRST_WEB_KEYS
            and str(fields.get("hostname") or "auto").casefold() != "none")


def catalog_new_web_fqdn_first(catalog, service, fields=()) -> bool:
    """Server-confirmed support plus an explicit http/https Service Object.

    Web intent is never inferred from a port, a name or an unclassified TCP object.
    """
    # An explicit name needs no publication domain on the Server; naming a service does.
    support = "pendingWebNames" if set(fields) & _FQDN_FIRST_WEB_KEYS else "pendingWebFqdnFirst"
    if (not isinstance(catalog, dict) or not isinstance(service, str)
            or type(catalog.get("pendingWebPublicationCAS")) is not int or catalog["pendingWebPublicationCAS"] != 1
            or type(catalog.get(support)) is not int or catalog[support] != 1):
        return False
    objects = [r for r in catalog.get("serviceObjects", []) if isinstance(r, dict)
               and str(r.get("name", "")).casefold() == service.casefold()]
    return len(objects) == 1 and objects[0].get("type") == "tcp" and objects[0].get("application") in ("http", "https")


def managed_new_web_fqdn_first(plane, client_id, name, service, fields=()) -> bool:
    """Server-side: new, explicitly Web-classified service on a Server that publishes hostnames."""
    from drlink_web_publication import publishing_enabled
    from frp_server_config import load_config, publication_domain
    if not isinstance(service, str):
        return False
    try:
        if not publication_domain(load_config(Path(plane.root or "/") / "etc/drlink/config.json")) and not (
                set(fields) & _FQDN_FIRST_WEB_KEYS and publishing_enabled(plane.root)):
            return False
    except Exception:
        return False
    obj = get_service_object(plane, service)
    if not obj or obj["type"] != "tcp" or obj["application"] not in ("http", "https"):
        return False
    if pending_web_managed_record(plane, client_id, name) or _managed_remote_service_definition(plane, client_id, name):
        return False
    return plane.conn.execute(
        "SELECT 1 FROM managed_remote_service_requests "
        "WHERE client_id=? AND name=? COLLATE NOCASE AND status='PENDING'", (client_id, name)).fetchone() is None


def _known_web_object(plane, service) -> bool:
    row = plane.conn.execute("SELECT payload FROM agent_object_catalog WHERE kind='service-object' AND name=? COLLATE NOCASE",
                             (str(service or ""),)).fetchone()
    try:
        obj = json.loads(row["payload"]) if row else {}
    except (TypeError, ValueError):
        return False
    return isinstance(obj, dict) and obj.get("type") == "tcp" and obj.get("application") in ("http", "https")


def agent_new_web_fqdn_first(plane, name, service, *, catalog=None, fields=()) -> bool:
    """Agent-side: only when the authenticated Server catalog confirms support.

    A Server without this feature leaves the Port behaviour. When the Server
    does not answer, a new Web service is refused instead of being given a Port
    that nobody asked for.
    """
    import drlink_mgmt_sync as mgmt
    if plane.conn.execute("SELECT 1 FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)).fetchone():
        return False
    try:
        if catalog is None:
            catalog = mgmt.fetch_server_catalog(root=plane.root)
        mgmt.pending_web_catalog_records(catalog)
    except mgmt.MgmtUnavailableError as exc:
        if _known_web_object(plane, service):
            raise ControlPlaneError(
                "The Server does not answer, and it names Web services. Run the command again when it does, "
                "or add publication port.\n\nNo changes were applied.") from exc
        return False
    except Exception:
        return False
    if any(isinstance(r, dict) and str(r.get("name", "")).casefold() == name.casefold()
           for r in catalog.get("ownedRemoteServices", [])):
        return False
    return catalog_new_web_fqdn_first(catalog, service, fields)


class WebNameChanged(ControlPlaneError):
    """The automatic hostname that was reviewed is taken; ``hostname`` is the one that is free now."""

    def __init__(self, message, hostname):
        super().__init__("%s.\nNo changes were applied." % message.rstrip("."))
        self.hostname = hostname


MOVE_TO_PORT_ON_SERVER = ("Remote Service %s is published by hostname. To use a Port instead, run on the Server:\n"
                          "  set managed-host <HOST> remote-service %s move start publication port\n\n"
                          "The hostname keeps working until the Port is verified.\n\nNo changes were applied.")


def change_pending_web_managed(plane, host, name, fields, *, cancel=False, observed=None, reviewed=None, selector_review=None,
                               expected_hostname=None, new_objects=()):
    """Server-owned reservation, not an Agent application or port request.

    ``expected_hostname`` is the automatic name of the Review: another one raises ``WebNameChanged``.
    ``new_objects`` (see ``create_new_objects``) are stored together with the publication, or not at all.
    """
    from frp_control_locks import ExclusiveFileLock, LockTimeout, registry_lock_path
    from frp_server_config import load_config
    from drlink_mgmt_sync import _require_managed_host
    from drlink_v24_runtime import remote_service_proxy_id
    from frp_hostname import WEB_ORIGIN_FIELDS, WEB_ORIGIN_CLI_FIELDS

    if detect_cli_role(plane.root) == "agent":
        raise ControlPlaneError(role_error_server_resource("Managed Host Remote Services"))
    client_id = plane.require_client(host)["id"]
    name = validate_public_name(name,"Remote Service name")
    root = Path(plane.root or "/")
    try:
        cfg = load_config(root / "etc/drlink/config.json")
        registry = Path(cfg["registry_file"])
        if not registry.is_absolute():
            raise ValueError("registry path must be absolute")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ControlPlaneError("Authoritative registry configuration unavailable") from exc
    # DNS is asked before the lock: a slow answer must not hold up any Agent.
    name_review = None if cancel else plane.review_web_name(client_id, name, fields.get("hostname"))
    if name_review is not None:
        name_review.expected = expected_hostname
    from drlink_web_names import WebNameTaken
    from drlink_web_publication import assert_not_moving
    try:
        with ExclusiveFileLock(registry_lock_path(root,registry)):
            try:
                state = json.loads(registry.read_text(encoding="utf-8"))
                if state.get("schema_version") != 2 or not isinstance(state["clients"],dict):
                    raise ValueError("invalid registry schema")
                services = state["clients"][client_id]["services"]
                if not isinstance(services,dict) or any(not isinstance(rec,dict) for rec in services.values()):
                    raise ValueError("invalid registry service inventory")
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ControlPlaneError("Authoritative registry unavailable or invalid") from exc
            aliases = {name.casefold(),remote_service_proxy_id(name).casefold()}
            if any(str(sid).casefold() in aliases or str(rec.get("name") or "").casefold() in aliases
                   for sid,rec in services.items()):
                raise ControlPlaneError("Pending FQDN conflicts with existing registry service")
            _require_managed_host(plane,client_id)
            assert_not_moving(plane, owner_id=client_id, name=name)
            current = pending_web_managed_record(plane,client_id,name)
            epoch = current_server_epoch(plane)
            if reviewed is not None:
                actual = (epoch, current["id"] if current else None,
                          current["generation"] if current else None)
                if actual != reviewed:
                    raise ControlPlaneError("PUBLICATION_CONFLICT: FQDN changed after review")
            if cancel:
                if not observed:
                    raise ControlPlaneError("Cancellation requires observed FQDN reservation")
                return plane.cancel_pending_web_publication(client_id,name,
                    expected_version={"id":observed["id"],"generation":observed["generation"]},
                    expected_epoch=observed["server_epoch"],
                    origin_contract=any(k in observed for k in WEB_ORIGIN_FIELDS))
            if fields.get("publication","fqdn") != "fqdn":
                raise ControlPlaneError((MOVE_TO_PORT_ON_SERVER % (name, name)).replace("<HOST>", str(host)))
            if not current and any(key not in fields for key in ("service","enabled")):
                raise ControlPlaneError("New FQDN requires service and enabled|disabled; destination defaults to this-host")
            if not current and _managed_remote_service_definition(plane,client_id,name):
                raise ControlPlaneError("Existing port publication requires reviewed migration")
            prior = current or {}
            expected = {"id":prior.get("id"),"generation":prior.get("generation")}
            destination = fields.get("destination",prior.get("destination","this-host"))
            service = fields.get("service",prior.get("service"))
            origin={k:fields[v] for k,v in WEB_ORIGIN_CLI_FIELDS.items() if v in fields}

            def reserve():
                selector = selector_review
                if selector is None:
                    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
                    from drlink_mgmt_sync import pending_web_service_review, pending_web_destination_review
                    target = resolve_authoritative_remote_target(plane,destination=destination,
                        owner_client_id=client_id,service_name=service)
                    selector = {"service":pending_web_service_review(target["service_object"]),
                        "destination":pending_web_destination_review(plane,client_id,destination,resolved=target)}
                return plane.reserve_pending_web_publication(client_id,name,
                    destination=destination, service=service, expected_selector=selector,
                    origin_fields=origin or None,origin_contract=bool(origin) or any(k in prior for k in WEB_ORIGIN_FIELDS),
                    enabled=fields["enabled"]=="yes" if "enabled" in fields else prior["desired_enabled"],
                    expected_version=expected,expected_epoch=epoch,name_review=name_review,
                    **{wire:fields[key] for key,wire in (("application","application"),("hostname","hostname"),
                        ("public-scheme","public_scheme"),("tls","tls_mode")) if key in fields})
            if not new_objects:
                return reserve()
            receipt = {}

            def both():
                with plane.batch():
                    create_new_objects(plane, new_objects)
                    receipt.update(reserve())
                return {"entity": {"type": "published-service", "id": receipt["id"], "name": receipt["name"]},
                        "operation": "reserve-fqdn", "after": "Hostname %s; no public port" % receipt["public_hostname"]}
            plane._mutate("reserve pending web publication %s" % name, "new objects and web publication", both)
            return receipt
    except LockTimeout as exc:
        raise ControlPlaneError("Authoritative registry busy; retry after the current operation") from exc
    except ControlPlaneError as exc:
        if isinstance(exc.__cause__, WebNameTaken):
            raise WebNameChanged(str(exc.__cause__), exc.__cause__.hostname) from exc
        raise


def _remote_rules_for(plane, client_id: str, destination: str, service: str) -> list[str]:
    """The enabled Remote Access Rules about connections to this destination and service."""
    if destination.lower() in ("this-host", "this_host", "self"):
        named = plane.conn.execute(
            "SELECT o.* FROM objects o JOIN managed_endpoints e ON e.object_id=o.id WHERE e.client_id=?",
            (client_id,)).fetchone()
    else:
        named = plane.get_object(destination)
    port = get_service_object(plane, service)
    if named is None or port is None:
        return []
    if named["type"] == "managed_endpoint":
        addresses = [a["address"] for a in plane.endpoint_addresses(named["name"]) if a["active"]]
    else:
        addresses = [str(v) for v in plane._object_values(named["id"])]
    return [rule["name"] for rule in plane.conn.execute(
                "SELECT id, name FROM policy_rules WHERE plane='remote' AND enabled=1 ORDER BY name")
            if rule_matches_service(plane, rule["id"], port["type"], int(port["port"]))
            and any(plane._ref_covers_destination(ref["ref_kind"], ref["ref_id"], address, named)
                    for ref in plane.conn.execute(
                        "SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id=?", (rule["id"],)).fetchall()
                    for address in (addresses or [""]))]


def remote_service_retarget_notice(plane, name: str, *, destination: Optional[str], service: Optional[str],
                                   client_id: Optional[str] = None) -> Optional[str]:
    """What an edit of a published service means for those who use it; None when they stay where they are."""
    if client_id is not None:
        now = _managed_remote_service_definition(plane, client_id, name)
        old = None if now is None else (now["destination"], now["service"], now["enabled"])
    else:
        row = plane.conn.execute("SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE AND delete_pending=0",
                                 (name,)).fetchone()
        old = None if row is None else (row["destination"], row["service_object"], row["enabled"])
    if old is None or not old[2] or not old[0] or not old[1]:
        return None
    new = (destination or old[0], service or old[1])
    if (new[0].casefold(), new[1].casefold()) == (old[0].casefold(), old[1].casefold()):
        return None
    lines = ["Remote Service '%s' keeps its public address and leads to %s (%s) from now on, instead of %s (%s)."
             % (name, new[0], new[1], old[0], old[1])]
    if client_id is None:
        lines.append("Who may connect follows the Remote Access Rules for the new destination. "
                     "On the Server: show remote-access")
    else:
        before, after = _remote_rules_for(plane, client_id, *old[:2]), _remote_rules_for(plane, client_id, *new)
        policy = get_access_policy(plane, "remote")
        lines += ["Remote Access Rules for it, before: %s" % (", ".join(before) or "(none)"),
                  "Remote Access Rules for it, after : %s" % (", ".join(after) or "(none)"),
                  "Remote Access Policy: %s, enforcement %s" % (policy["mode"] or "not configured", policy["enforcement"])]
    return "\n".join(lines)


def tested_remote_service(plane, destination: str, service: str) -> Optional[dict]:
    """The Remote Service that leads to this destination and service, one in use before a disabled one.

    None where a hostname leads there: its state is that of its publication, see show remote-services.
    """
    cid = _managed_host_client_id_from_name(plane, destination)
    rows = plane.conn.execute(
        "SELECT s.name, s.client_id, s.enabled, s.publication_mode, m.status, m.runtime_verified "
        "FROM published_services s JOIN remote_service_meta m ON m.service_id=s.id "
        "JOIN service_objects o ON o.id=m.service_object_id "
        "WHERE s.released=0 AND o.name=? COLLATE NOCASE AND (m.destination_name=? COLLATE NOCASE "
        "OR m.destination_client_id=? OR (s.client_id=? AND m.destination_name='this-host' COLLATE NOCASE)) "
        "ORDER BY s.name", (service, destination, cid, cid)).fetchall()
    if any(row["publication_mode"] == "fqdn" for row in rows):
        return None
    found = [
        {"name": row["name"], "status": inventory_remote_service_status(
            plane, plane.require_client(row["client_id"]), enabled=bool(row["enabled"]),
            stored_status=row["status"], runtime_verified=bool(row["runtime_verified"]))}
        for row in rows]
    return min(found, key=lambda item: ("HEALTHY", "DEGRADED", "DISABLED").index(item["status"]), default=None)


def queue_managed_remote_service(plane, host: str, name: str, *,
                                 destination: Optional[str] = None,
                                 service: Optional[str] = None,
                                 enabled: Optional[bool] = None,
                                 public_hostname=_UNREVIEWED_REMOTE_SERVICE,
                                 delete: bool = False,
                                 expected_definition=_UNREVIEWED_REMOTE_SERVICE,
                                 new_objects=(), _to_port: bool = False) -> dict:
    """Queue an explicit Server operator request, without claiming Agent activation.

    ``new_objects`` (see ``create_new_objects``) are stored together with the request, or not at all.
    """
    from drlink_mgmt_sync import _require_managed_host
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target

    if new_objects:
        def both():
            with plane.batch():
                create_new_objects(plane, new_objects)
                return queue_managed_remote_service(
                    plane, host, name, destination=destination, service=service, enabled=enabled,
                    public_hostname=public_hostname, delete=delete, expected_definition=expected_definition)
        return plane._mutate("set managed-host remote-service %s" % name, "new objects and Remote Service request", both)

    if detect_cli_role(plane.root) == "agent":
        raise ControlPlaneError(role_error_server_resource("Managed Host Remote Services"))
    name = validate_public_name(name, "Remote Service name")
    client = plane.require_client(host)
    client_id = client["id"]

    def write():
        nonlocal name
        _require_managed_host(plane, client_id)
        _expire_managed_requests(plane, client_id)
        stored = plane.conn.execute("SELECT name,publication_mode FROM published_services WHERE client_id=? "
                                    "AND name=? COLLATE NOCASE AND released=0 ORDER BY created_at, rowid",
                                    (client_id, name)).fetchone()
        if stored is not None:
            name = stored["name"]   # another letter case is the same name
        if stored is not None and stored["publication_mode"] == "fqdn" and not _to_port:
            raise ControlPlaneError("Pending FQDN publication requires explicit web lifecycle handling")
        if plane.conn.execute(
            "SELECT 1 FROM managed_remote_service_requests "
            "WHERE client_id=? AND name=? COLLATE NOCASE AND status='PENDING'",
            (client_id, name),
        ).fetchone():
            raise ControlPlaneError("A Remote Service request is already pending for this host and name.")
        existing = _managed_remote_service_definition(plane, client_id, name)
        if expected_definition is not _UNREVIEWED_REMOTE_SERVICE and existing != expected_definition:
            raise ControlPlaneError("Remote Service changed after review. No changes were applied.")
        if public_hostname is not _UNREVIEWED_REMOTE_SERVICE and \
                "hostname_v1" not in managed_request_capabilities(plane, client_id):
            raise ControlPlaneError(
                "This Agent has not advertised per-service hostname request support. "
                "Synchronize the Agent before assigning or clearing a hostname.")
        if existing and (not existing["destination"] or not existing["service"]):
            raise ControlPlaneError("Existing publication lacks a synchronized Remote Service definition.")
        if delete:
            if existing is None:
                raise ControlPlaneError("Remote Service not found on this Managed Host.")
            from drlink_web_publication import assert_not_moving
            assert_not_moving(plane,owner_id=client_id,name=name)
            desired = {}
        else:
            if existing is None and (service is None or enabled is None):
                raise ControlPlaneError("New Remote Service requires service and enabled|disabled; destination defaults to this-host.")
            desired = {
                "destination": destination if destination is not None else existing["destination"] if existing else "this-host",
                "service": service if service is not None else existing["service"],
                "enabled": enabled if enabled is not None else existing["enabled"],
            }
            if public_hostname is not _UNREVIEWED_REMOTE_SERVICE:
                from frp_hostname import normalize_public_hostname
                try:
                    desired["public_hostname"] = normalize_public_hostname(public_hostname)
                except ValueError as exc:
                    raise ControlPlaneError(str(exc)) from exc
            if not isinstance(desired["enabled"], bool):
                raise ControlPlaneError("Invalid Remote Service enabled state.")
            target = resolve_authoritative_remote_target(
                plane, destination=desired["destination"], owner_client_id=client_id,
                service_name=desired["service"])
            duplicate = _managed_remote_service_duplicate(
                plane, client_id, name, desired["destination"], desired["service"],
                target.get("destination_client_id") or "")
            if duplicate:
                raise ControlPlaneError(_duplicate_remote_service_message(
                    client_id, desired["destination"], desired["service"], duplicate))
            duplicate = _pending_remote_service_duplicate(
                plane, client_id, name, desired["destination"], desired["service"],
                target.get("destination_client_id") or "")
            if duplicate:
                raise ControlPlaneError(
                    "ERROR:\nRemote Service request '%s' already claims Destination '%s' + Service '%s'.\n\n"
                    "Cancel it first: unset managed-host %s remote-service-request %s\n\nNo changes were applied."
                    % (duplicate, desired["destination"], desired["service"], client_id, duplicate))
            if existing:
                old = plane.conn.execute("SELECT type FROM service_objects WHERE name=? COLLATE NOCASE",
                                         (existing["service"],)).fetchone()
                if old and old["type"] != target["service_object"]["type"]:
                    raise ControlPlaneError("Changing TCP pool type requires deleting and recreating the Remote Service.")
        # Only requests with a recorded Agent result may be superseded here.
        for previous in plane.conn.execute(
            "SELECT id FROM managed_remote_service_requests WHERE client_id=? AND name=? COLLATE NOCASE "
            "AND status='FAILED' AND reason='ACTIVATION_PENDING'", (client_id, name)).fetchall():
            _transitions.transition(plane.conn, "managed_remote_service_requests", previous["id"],
                                    frm="FAILED", frm_reason="ACTIVATION_PENDING", to="FAILED",
                                    reason="SUPERSEDED", client_id=client_id)
        request_id = _new_id("rsreq")
        ref_versions = None if delete else json.dumps(
            managed_request_reference_versions(plane, client_id, desired), sort_keys=True)
        plane.conn.execute(
            "INSERT INTO managed_remote_service_requests(id,client_id,name,operation,desired_json,"
            "expected_json,status,created_at,ref_versions) VALUES(?,?,?,?,?,?,'PENDING',?,?)",
            (request_id, client_id, name, "delete" if delete else "set",
             json.dumps(desired, sort_keys=True), json.dumps(existing, sort_keys=True), utc_now_iso(), ref_versions),
        )
        return {"id": request_id, "status": "PENDING",
                "entity": {"type": "managed-remote-service-request", "id": request_id, "name": name},
                "operation": "queue-delete" if delete else "queue-set",
                "after": "host %s Remote Service %s pending Agent application" % (client_id, name)}

    # Queue intent is operation state; the actual publication changes configuration.
    return plane.operate("set managed-host remote-service request", "Queue Managed Host Remote Service",
                         write)


def pending_managed_remote_service_request_lines(plane) -> list[str]:
    """Operator lines for every unapplied Server request (they are not Configuration)."""
    return [
        "%s  %s  %s  (cancel: unset managed-host %s remote-service-request %s)"
        % (r["id"], r["client_id"], r["name"], r["client_id"], r["name"])
        for r in plane.conn.execute(
            "SELECT id, client_id, name, status, delivered_at, created_at FROM managed_remote_service_requests "
            "WHERE status='PENDING' ORDER BY rowid LIMIT 50")
        if not _managed_request_expired(r)
    ]


def cancel_managed_remote_service_request(plane, host: str, name: str) -> dict:
    """Cancel a Server operator request that the Agent has not applied yet."""
    if detect_cli_role(plane.root) == "agent":
        raise ControlPlaneError(role_error_server_resource("Managed Host Remote Services"))
    name = validate_public_name(name, "Remote Service name")
    client_id = plane.require_client(host)["id"]

    def write():
        row = plane.conn.execute(
            "SELECT id, delivered_at FROM managed_remote_service_requests "
            "WHERE client_id=? AND name=? COLLATE NOCASE AND status='PENDING'",
            (client_id, name),
        ).fetchone()
        if row is None:
            raise ControlPlaneError("No pending Remote Service request for this host and name.")
        entity = {"type": "managed-remote-service-request", "id": row["id"], "name": name}
        if row["delivered_at"] is None:
            _transitions.transition(plane.conn, "managed_remote_service_requests", row["id"],
                                    frm="PENDING", to="FAILED", reason="CANCELLED")
            return {"id": row["id"], "status": "FAILED", "reason": "CANCELLED", "entity": entity,
                    "operation": "cancel",
                    "after": "host %s Remote Service request %s cancelled" % (client_id, name)}
        # The Agent already holds this request and may be applying it: record the wish and let
        # the Agent's receipt decide, instead of overwriting a result that is still to come.
        marked = plane.conn.execute(
            "UPDATE managed_remote_service_requests SET cancel_requested_at=COALESCE(cancel_requested_at,?) "
            "WHERE id=? AND status='PENDING'", (utc_now_iso(), row["id"])).rowcount
        if marked != 1:
            raise _transitions.TransitionLost("Remote Service request changed; retry the cancel.")
        return {"id": row["id"], "status": "PENDING", "cancel_requested": True, "entity": entity,
                "operation": "cancel-requested",
                "after": "host %s Remote Service request %s cancel requested; the Agent already "
                         "received it and will report the result" % (client_id, name)}

    return plane.operate("cancel managed-host remote-service request",
                         "Cancel Managed Host Remote Service request", write)


def _managed_request_publication_valid(plane, client_id: str, row) -> bool:
    """Server-side evidence that the Agent publication satisfies a queued request."""
    current = _managed_remote_service_definition(plane, client_id, row["name"])
    desired = json.loads(row["desired_json"])
    expected = json.loads(row["expected_json"])
    valid = current is None if row["operation"] == "delete" else False
    if row["operation"] == "set" and current is not None:
        from drlink_upgrade_reconcile import resolve_authoritative_remote_target
        try:
            want = resolve_authoritative_remote_target(
                plane, destination=desired["destination"], owner_client_id=client_id,
                service_name=desired["service"])
            have = resolve_authoritative_remote_target(
                plane, destination=current["destination"], owner_client_id=client_id,
                service_name=current["service"])
            publication = plane.conn.execute(
                "SELECT target_mode,target_host,target_port FROM published_services "
                "WHERE client_id=? AND name=? COLLATE NOCASE AND released=0",
                (client_id, row["name"]),
            ).fetchone()
            valid = (publication is not None and
                     all(publication[k] == want[k] for k in ("target_mode", "target_host", "target_port")) and
                     current["endpoint_port"] is not None and
                     # A Port that was still to be allocated is new, not another one.
                     ((expected or {}).get("endpoint_port") in (None, current["endpoint_port"])) and
                     current["enabled"] == desired["enabled"] and
                     ("public_hostname" not in desired or
                      current.get("public_hostname") == desired.get("public_hostname")) and
                     have["service_object"]["id"] == want["service_object"]["id"] and
                     all(have.get(k) == want.get(k) for k in (
                         "target_mode", "target_host", "target_port", "destination_client_id")))
        except ControlPlaneError:
            valid = False
    return valid


def _managed_request_runtime_verified(plane, client_id: str, row) -> bool:
    """Enabled publications need verified HEALTHY runtime, not just saved intent."""
    if row["operation"] != "set" or not json.loads(row["desired_json"]).get("enabled"):
        return True
    meta = plane.conn.execute(
        "SELECT m.runtime_verified,m.status FROM published_services p "
        "JOIN remote_service_meta m ON m.service_id=p.id "
        "WHERE p.client_id=? AND p.name=? COLLATE NOCASE AND p.released=0",
        (client_id, row["name"])).fetchone()
    return bool(meta is not None and meta["runtime_verified"] and meta["status"] == "HEALTHY")


def promote_activation_pending_requests(plane, client_id: str) -> int:
    """Promote ACTIVATION_PENDING receipts once the Agent healed and Server evidence matches.

    Rows superseded by a newer request for the same name are excluded in SQL, so they can never
    starve a promotable row behind a scan limit.
    """
    promoted = 0
    for row in plane.conn.execute(
        "SELECT r.* FROM managed_remote_service_requests r WHERE r.client_id=? AND r.status='FAILED' "
        "AND r.reason='ACTIVATION_PENDING' AND NOT EXISTS ("
        "SELECT 1 FROM managed_remote_service_requests n WHERE n.client_id=r.client_id "
        "AND n.name=r.name COLLATE NOCASE AND n.rowid>r.rowid) ORDER BY r.rowid", (client_id,)
    ).fetchall():
        if not _managed_request_publication_valid(plane, client_id, row):
            continue
        if not _managed_request_runtime_verified(plane, client_id, row):
            continue

        def write(request_id=row["id"], name=row["name"]):
            latest = plane.conn.execute(
                "SELECT r.* FROM managed_remote_service_requests r WHERE r.id=? "
                "AND r.status='FAILED' AND r.reason='ACTIVATION_PENDING' AND NOT EXISTS ("
                "SELECT 1 FROM managed_remote_service_requests n WHERE n.client_id=r.client_id "
                "AND n.name=r.name COLLATE NOCASE AND n.rowid>r.rowid)", (request_id,)).fetchone()
            if latest is None or not _managed_request_publication_valid(plane, client_id, latest):
                raise NoOpMutation("Remote Service promotion evidence changed")
            if not _managed_request_runtime_verified(plane, client_id, latest):
                raise NoOpMutation("Remote Service runtime no longer verified")
            _transitions.transition(plane.conn, "managed_remote_service_requests", request_id,
                                    frm="FAILED", frm_reason="ACTIVATION_PENDING", to="APPLIED")
            return {"entity": {"type": "managed-remote-service-request", "id": request_id, "name": name},
                    "operation": "promote", "after": "APPLIED"}

        try:
            plane.operate("mgmt remote-service request promotion", "Agent Remote Service request result", write)
        except (NoOpMutation, _transitions.TransitionLost):
            continue  # evidence changed or another writer won the row
        promoted += 1
    return promoted


def _managed_receipt_reason(result: dict) -> str:
    reason = result.get("reason") or ""
    if reason not in ("", "CONFLICT", "INTERRUPTED", "APPLY_FAILED", "ACTIVATION_PENDING", "CANCELLED"):
        return "APPLY_FAILED"
    return reason


def _record_agent_history(plane, row, entity: dict, result: dict, *, stale_epoch: bool = False) -> dict:
    """Append history inside the caller's operation transaction, without rewriting final state."""
    entry = {"status": result["status"], "reason": _managed_receipt_reason(result)}
    if result.get("epoch") is not None:
        entry["epoch"] = result["epoch"]
    if stale_epoch:
        entry["stale_epoch"] = True
    history = json.loads(row["agent_history"] or "[]")
    if any(all(h.get(k) == entry.get(k) for k in ("status", "reason", "epoch", "stale_epoch"))
           for h in history):
        raise NoOpMutation("Remote Service receipt history already recorded")
    entry["at"] = utc_now_iso()
    _transitions.append_managed_request_history(plane.conn, row["id"], history + [entry])
    return {"entity": entity, "operation": "receipt-after-final",
            "after": "receipt %s ignored; recorded %s %s" %
                     (result["status"], row["status"], row["reason"])}


def acknowledge_managed_remote_service_requests(plane, client_id: str, results: list) -> list[dict]:
    """Validate epoch, ownership, publication and receipt disposition in one write scope."""
    if not isinstance(results, list) or len(results) > 8:
        raise ControlPlaneError("Invalid Remote Service request receipts.")
    seen = set()
    for result in results:
        if not isinstance(result, dict) or result.get("status") not in ("APPLIED", "FAILED"):
            raise ControlPlaneError("Invalid Remote Service request receipt.")
        rid = result.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"rsreq_[0-9a-f]{16}", rid) or rid in seen:
            raise ControlPlaneError("Invalid Remote Service request receipt identity.")
        seen.add(rid)
        echoed = result.get("epoch")
        if echoed is not None and not isinstance(echoed, str):
            raise ControlPlaneError("Invalid Remote Service request receipt epoch.")
    if any(r.get("epoch") is not None for r in results):
        current_server_epoch(plane)
    outcomes = []
    for result in results:
        rid = result["id"]
        echoed = result.get("epoch")
        outcome = {"id": rid}

        def write():
            row = plane.conn.execute(
                "SELECT * FROM managed_remote_service_requests WHERE id=? AND client_id=?",
                (rid, client_id)).fetchone()
            entity = {"type": "managed-remote-service-request", "id": rid}
            if row is not None:
                entity["name"] = row["name"]
            if echoed is not None and echoed != current_server_epoch(plane):
                outcome["disposition"] = "STALE_EPOCH"
                if row is not None:
                    return _record_agent_history(plane, row, entity, result, stale_epoch=True)
                return {"entity": entity, "operation": "receipt-stale-epoch",
                        "after": "receipt %s ignored" % result["status"]}
            if row is None:
                raise ControlPlaneError("Unknown Remote Service request for this Managed Host.")
            if row["status"] != "PENDING":
                outcome.update(disposition="ALREADY_FINAL", status=row["status"], reason=row["reason"])
                if (result["status"], _managed_receipt_reason(result)) != (row["status"], row["reason"]):
                    return _record_agent_history(plane, row, entity, result)
                raise NoOpMutation("Remote Service receipt already recorded")
            status = result["status"]
            reason = _managed_receipt_reason(result)
            if status == "APPLIED":
                if not _managed_request_publication_valid(plane, client_id, row):
                    status, reason = "FAILED", "PUBLICATION_MISMATCH"
                elif not _managed_request_runtime_verified(plane, client_id, row):
                    status, reason = "FAILED", "ACTIVATION_PENDING"
            if status == "FAILED" and reason == "CANCELLED" and row["effect_applied_at"]:
                # A committed publication cannot truthfully be reported as never applied.
                _record_agent_history(plane, row, entity, result)
                reason = "CANCEL_AFTER_EFFECT"
            _transitions.transition(plane.conn, "managed_remote_service_requests", rid,
                                    frm="PENDING", to=status, reason=reason, client_id=client_id)
            outcome["disposition"] = "RECORDED"
            return {"entity": entity, "operation": "acknowledge",
                    "after": status + (" " + reason if reason else "")}

        try:
            plane.operate("mgmt remote-service request acknowledgement", "Agent Remote Service request result", write)
        except NoOpMutation:
            pass
        outcomes.append(outcome)
    return outcomes


def _recover_started_remote_service_request(plane, request: dict, name: str, operation: str) -> tuple:
    """Resolve a STARTED receipt (apply began, result never recorded) from the Agent's real state.

    The request is never re-applied, so a lost acknowledgement cannot replay over a later local
    edit. The result must still match what the Agent actually holds: a crash after the effect was
    saved must not be reported as INTERRUPTED. A deletion that is in place is APPLIED. A set whose
    definition is in place is ACTIVATION_PENDING because runtime activation was not recorded; the
    Server promotes it once its own publication evidence is verified. Anything else is INTERRUPTED.
    """
    saved = plane.conn.execute(
        "SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)
    ).fetchone()
    if operation == "delete":
        return ("APPLIED", "") if saved is None else ("FAILED", "INTERRUPTED")
    desired = request.get("desired")
    if (saved is None or saved["delete_pending"] or not isinstance(desired, dict)
            or saved["pending_allocation"] or saved["endpoint_port"] is None):
        return "FAILED", "INTERRUPTED"
    # A self destination is stored under the Agent's own host name, while the request may carry
    # the this-host/self alias; both name the same destination.
    identity = load_agent_identity(getattr(plane, "root", None))
    self_names = {"this-host", "this_host", "self",
                  str(identity.get("hostname") or identity.get("label") or "").casefold()} - {""}

    def _destination_key(value) -> str:
        text = str(value).casefold()
        return "this-host" if text in self_names else text

    in_place = (
        _destination_key(saved["destination"]) == _destination_key(desired.get("destination"))
        and str(saved["service_object"]).casefold() == str(desired.get("service")).casefold()
        and bool(saved["enabled"]) == desired.get("enabled")
    )
    if "public_hostname" in desired:
        in_place = in_place and saved["public_hostname"] == desired["public_hostname"]
    return ("FAILED", "ACTIVATION_PENDING") if in_place else ("FAILED", "INTERRUPTED")


def managed_request_digest(request: dict) -> str:
    """Hash immutable intent; delivery and cancellation may legitimately change."""
    intent = {key: request.get(key) for key in
              ("id", "client_id", "name", "operation", "desired", "expected")}
    return hashlib.sha256(json.dumps(intent, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False).encode("utf-8")).hexdigest()


def _write_agent_request_receipt(plane, rid: str, status: str, reason: str, *, insert: bool,
                                 epoch: Optional[str] = None, desired_hash: Optional[str] = None,
                                 detail: Optional[str] = None) -> None:
    """Record an Agent receipt as operation state, including the original delivery identity."""
    def writer():
        if insert:
            plane.conn.execute(
                "INSERT INTO agent_remote_service_request_receipts(id,status,reason,epoch,desired_hash) "
                "VALUES(?,?,?,?,?)", (rid, status, reason, epoch, desired_hash))
        else:
            _transitions.transition(plane.conn, "agent_remote_service_request_receipts", rid,
                                    frm="STARTED", to=status, reason=reason)
            if detail:
                plane.conn.execute("UPDATE agent_remote_service_request_receipts SET detail=? WHERE id=?",
                                   (detail, rid))
        return {"entity": {"type": "remote_service_request_receipt", "id": rid},
                "operation": "receipt", "after": status}
    plane.operate("remote-service-request-receipt", rid, writer)


def _accept_managed_receipt_acks(plane, sent: list, response: dict) -> None:
    """Only mark a persisted, transmitted receipt acknowledged on an explicit Server response."""
    if not isinstance(response, dict) or "remote_service_acks" not in response:
        return  # legacy Server: retain receipts, do not infer confirmation
    transmitted = {r["id"]: r for r in sent}
    acks = response["remote_service_acks"]
    if not isinstance(acks, list) or len(acks) > len(sent):
        raise ControlPlaneError("Invalid Remote Service receipt acknowledgement.")
    confirmed = set()
    for ack in acks:
        if not isinstance(ack, dict) or ack.get("id") not in transmitted:
            raise ControlPlaneError("Unexpected Remote Service receipt acknowledgement.")
        rid = ack["id"]
        if (rid in confirmed or ack.get("epoch") != transmitted[rid].get("epoch")
                or ack.get("disposition") not in ("RECORDED", "ALREADY_FINAL", "STALE_EPOCH")):
            raise ControlPlaneError("Invalid Remote Service receipt acknowledgement identity.")
        confirmed.add(rid)
    if not confirmed:
        return
    def writer():
        changed = 0
        for rid in confirmed:
            receipt = transmitted[rid]
            changed += plane.conn.execute(
                "UPDATE agent_remote_service_request_receipts SET acked_at=? "
                "WHERE id=? AND epoch IS ? AND status=? AND reason=? AND acked_at IS NULL",
                (utc_now_iso(), rid, receipt.get("epoch"), receipt["status"], receipt["reason"])).rowcount
        if not changed:
            raise NoOpMutation("Receipts already acknowledged")
        # Both sides have the result. Only what the Server may still ask about is kept.
        plane.conn.execute(
            "DELETE FROM agent_remote_service_request_receipts WHERE acked_at IS NOT NULL AND rowid NOT IN "
            "(SELECT rowid FROM agent_remote_service_request_receipts ORDER BY rowid DESC LIMIT ?)",
            (_KEPT_FINISHED_REQUESTS,))
        return {"entity": {"type": "remote_service_request_receipt", "id": ",".join(sorted(confirmed))},
                "operation": "acknowledged", "after": "%d receipt(s) acknowledged" % changed}
    try:
        plane.operate("remote-service-receipt-ack", "Confirm Agent receipts", writer)
    except NoOpMutation:
        pass


NAME_TABLES = {
    "network-object": ("Network Object", "objects", ""),
    "network-group": ("Network Group", "object_groups", ""),
    "service-object": ("Service Object", "service_objects", ""),
    "service-group": ("Service Group", "service_groups", ""),
    "permission-object": ("Permission Object", "permission_objects", ""),
    "permission-group": ("Permission Group", "permission_groups", ""),
    "remote-access": ("Remote Access Rule", "policy_rules", " AND plane = 'remote'"),
    "internet-access": ("Internet Access Rule", "policy_rules", " AND plane = 'internet'"),
    "ai-access": ("AI Access Rule", "ai_policy_rules", ""),
    "ai-identity": ("AI Identity", "ai_principals", ""),
    "remote-service": ("Remote Service", "agent_remote_services", ""),
}


def refuse_name_in_other_case(plane, res: str, name: str) -> None:
    """``set`` with ``OFFICE`` must not silently change the stored ``office``."""
    if res not in NAME_TABLES:
        return
    label, table, scope = NAME_TABLES[res]
    row = plane.conn.execute(
        "SELECT name FROM %s WHERE name = ? COLLATE NOCASE%s" % (table, scope), (name,)
    ).fetchone()
    if row is not None and str(row[0]).casefold() == name.casefold() and row[0] != name:
        raise ControlPlaneError(
            "ERROR:\n%s '%s' already exists. Names that differ only in letter case are the same name.\n\n"
            "To change it, use: set %s %s\n\nNo changes were applied." % (label, row[0], res, row[0])
        )


def failed_server_request(plane, name: str) -> str:
    """Why the newest request of the Server for this Remote Service failed here; it stays on this Agent."""
    row = plane.conn.execute(
        "SELECT detail FROM agent_remote_service_request_receipts WHERE status='FAILED' "
        "AND lower(substr(detail,1,length(?)+1))=lower(?)||':' ORDER BY rowid DESC LIMIT 1", (name, name)).fetchone()
    return str(row["detail"]).partition(": ")[2] if row else ""


def retry_managed_remote_service_receipts(plane, *, root: Optional[str] = None) -> Optional[dict]:
    """Re-report completed receipts, even when the Server no longer delivers their request."""
    import drlink_mgmt_sync as mgmt
    rows = plane.conn.execute(
        "SELECT id,status,reason,epoch FROM agent_remote_service_request_receipts "
        "WHERE acked_at IS NULL AND status IN ('APPLIED','FAILED') AND epoch IS NOT NULL "
        "ORDER BY rowid LIMIT 8").fetchall()
    if not rows:
        return None
    results = [dict(r) for r in rows]
    response = mgmt.report_agent_lifecycle_on_server(root=root, remote_service_results=results)
    _accept_managed_receipt_acks(plane, results, response)
    return response


def apply_managed_remote_service_requests(plane, requests: list, *, root: Optional[str] = None) -> dict:
    """Apply authenticated typed requests through the ordinary local Remote Service operations."""
    import drlink_mgmt_sync as mgmt
    import drlink_v24_runtime as runtime
    from frp_control_locks import ExclusiveFileLock, LockTimeout

    actual_root = root if root is not None else getattr(plane, "root", None)
    if not _agent_synchronize_lock_held():
        lock_path = runtime._client_state_path(actual_root).with_name("client-synchronize.lock")
        try:
            with ExclusiveFileLock(lock_path, timeout=float(os.environ.get("DRLINK_SYNCHRONIZE_LOCK_TIMEOUT") or 180)):
                previous_depth = _agent_synchronize_lock_enter()
                try:
                    return apply_managed_remote_service_requests(plane, requests, root=actual_root)
                finally:
                    _agent_synchronize_lock_restore(previous_depth)
        except LockTimeout:
            return {"status": "DEFERRED", "updated": 0, "results": []}
    if not isinstance(requests, list) or len(requests) > 8 or not mgmt._load_response_mac(actual_root):
        raise ControlPlaneError("Remote Service requests require enrolled management response authentication.")
    if getattr(plane, "_batch_mode", False) or plane.conn.in_transaction:
        raise ControlPlaneError("Remote Service requests require an autonomous Agent transaction.")
    machine_id = load_agent_identity(actual_root).get("machine_id")
    results = []
    for request in requests:
        if not isinstance(request, dict) or request.get("client_id") != machine_id:
            raise ControlPlaneError("Remote Service request does not target this Agent.")
        rid = request.get("id")
        if not isinstance(rid, str) or not re.fullmatch(r"rsreq_[0-9a-f]{16}", rid):
            raise ControlPlaneError("Invalid Remote Service request identity.")
        name = validate_public_name(request.get("name"), "Remote Service name")
        operation = request.get("operation")
        if operation not in ("set", "delete") or "expected" not in request:
            raise ControlPlaneError("Unsupported Remote Service request operation.")
        request_epoch = request.get("epoch")
        if request_epoch is not None and not isinstance(request_epoch, str):
            raise ControlPlaneError("Invalid Remote Service request epoch.")
        digest = managed_request_digest(request)
        receipt = plane.conn.execute(
            "SELECT status,reason,epoch,desired_hash FROM agent_remote_service_request_receipts WHERE id=?",
            (rid,)).fetchone()
        receipt_epoch = receipt["epoch"] if receipt is not None else request_epoch
        if receipt is not None and receipt["desired_hash"] is not None and receipt["desired_hash"] != digest:
            raise ControlPlaneError("Remote Service request identity was reused with different intent.")
        stored_status, detail = "STARTED", ""
        if receipt is not None:
            status, reason = receipt["status"], receipt["reason"]
            stored_status = status
            if status == "STARTED":
                status, reason = _recover_started_remote_service_request(plane, request, name, operation)
        elif request.get("cancel_requested") is True:
            # F-16: the Server cancelled after delivery. Nothing was started
            # here, so record a final receipt and do not apply the request.
            status, reason = "FAILED", "CANCELLED"
            _write_agent_request_receipt(plane, rid, status, reason, insert=True,
                                         epoch=receipt_epoch, desired_hash=digest)
            stored_status = status
        else:
            current = plane.conn.execute(
                "SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)
            ).fetchone()
            current_def = None if current is None else {
                "destination": current["destination"], "service": current["service_object"],
                "enabled": bool(current["enabled"]), "endpoint_port": current["endpoint_port"],
            }
            if current_def is not None and current["public_hostname"]:
                current_def["public_hostname"] = current["public_hostname"]
            _write_agent_request_receipt(plane, rid, "STARTED", "", insert=True,
                                         epoch=receipt_epoch, desired_hash=digest)
            status, reason = "FAILED", "CONFLICT"
            activation_pending = False
            if current_def == request.get("expected") and not (current and current["delete_pending"]):
                try:
                    managed_request = ({"id": rid, "epoch": request["epoch"]}
                                       if isinstance(request.get("epoch"), str) else None)
                    context = {"managed_request": managed_request} if managed_request is not None else {}
                    if operation == "delete":
                        unset_remote_service_agent(plane, name, root=actual_root, server_reachable=True, **context)
                    else:
                        desired = request["desired"]
                        if not isinstance(desired, dict) or set(desired) not in (
                                {"destination", "service", "enabled"},
                                {"destination", "service", "enabled", "public_hostname"}) \
                                or not isinstance(desired["enabled"], bool):
                            raise ControlPlaneError("Invalid typed Remote Service request.")
                        hostname_arg = desired.get("public_hostname") if "public_hostname" in desired else None
                        if "public_hostname" in desired and hostname_arg is None:
                            hostname_arg = ""  # explicit clear; None normally means preserve local intent
                        applied = set_remote_service_agent(
                            plane, name, destination=desired["destination"], service=desired["service"],
                            enabled=desired["enabled"], public_hostname=hostname_arg,
                            oneshot=True, root=actual_root, server_reachable=True, **context)
                        activation_pending = bool(applied.get("activation_failed"))
                        if activation_pending and request.get("move") is True:
                            # The hostname serves this name. A Port that does not come up is given back; the operator asks again.
                            why = str((applied.get("view") or {}).get("reason") or "it did not start")
                            unset_remote_service_agent(plane, name, root=actual_root, server_reachable=True)
                            raise ControlPlaneError("The Port was opened and closed again: %s" % why)
                    saved = plane.conn.execute(
                        "SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)
                    ).fetchone()
                    if operation == "delete":
                        if saved is not None:
                            raise ControlPlaneError("Agent deletion is not synchronized.")
                    elif saved is None or saved["delete_pending"]:
                        raise ControlPlaneError("Agent publication is not synchronized.")
                    elif activation_pending:
                        pass
                    elif saved["pending_allocation"] or saved["endpoint_port"] is None:
                        raise ControlPlaneError("Agent publication is not synchronized.")
                    status, reason = ("FAILED", "ACTIVATION_PENDING") if activation_pending else ("APPLIED", "")
                except Exception as exc:
                    # Do not return raw exception text or arbitrary Agent data to the Server.
                    status, reason = "FAILED", "APPLY_FAILED"
                    detail = _brief_error(exc) if isinstance(exc, ControlPlaneError) else type(exc).__name__
        if stored_status == "STARTED" and status != "STARTED":
            _write_agent_request_receipt(plane, rid, status, reason, insert=False,
                                         detail="%s: %s" % (name, detail) if detail else None)
            if detail:
                sys.stderr.write("Request of the Server for Remote Service '%s' failed: %s\n" % (name, detail))
        receipt_result = {"id": rid, "status": status, "reason": reason}
        if isinstance(receipt_epoch, str):
            # A replay reports the original delivery, never the new delivery's epoch.
            receipt_result["epoch"] = receipt_epoch
        results.append(receipt_result)
    if results:
        response = mgmt.report_agent_lifecycle_on_server(root=actual_root, remote_service_results=results)
        _accept_managed_receipt_acks(plane, results, response)
    return {"status": "DEGRADED" if any(r["status"] != "APPLIED" for r in results) else "SYNCHRONIZED",
            "updated": sum(r["status"] == "APPLIED" for r in results), "results": results}


def synchronize_agent_remote_services(plane_db, *, root: Optional[str] = None,
                                      force_runtime: bool = False,
                                      server_verification_only: bool = False) -> dict:
    """Serialize Agent reconciliation across CLI and lifecycle-worker callers."""
    import drlink_v24_runtime as runtime
    from frp_control_locks import ExclusiveFileLock, LockTimeout

    actual_root = root if root is not None else getattr(plane_db, "root", None)
    lock_path = runtime._client_state_path(actual_root).with_name("client-synchronize.lock")
    timeout = float(os.environ.get("DRLINK_SYNCHRONIZE_LOCK_TIMEOUT") or 180)
    try:
        with ExclusiveFileLock(lock_path, timeout=timeout):
            previous_lock_depth = _agent_synchronize_lock_enter()
            try:
                return _synchronize_agent_remote_services_locked(
                    plane_db,
                    root=root,
                    force_runtime=force_runtime,
                    server_verification_only=server_verification_only,
                )
            finally:
                _agent_synchronize_lock_restore(previous_lock_depth)
    except LockTimeout:
        return {
            "status": "DEGRADED",
            "updated": 0,
            "affected": [],
            "runtime_error": (
                "Another Agent synchronization is already in progress; "
                "retry after it finishes."
            ),
        }


def _synchronize_agent_remote_services_locked(plane_db, *, root: Optional[str] = None,
                                             force_runtime: bool = False,
                                             server_verification_only: bool = False) -> dict:
    """Reconnect synchronization: allocate pending endpoints, apply deletes, revalidate deps."""
    # Enrollment projection is a lifecycle write. show/status must not do it.
    # It also moves an untouched seed that an older installation bound to the Agent itself.
    projected = project_enrolled_services_into_agent_catalog(plane_db, root=root)
    # Every bootstrap seed name is protected, not only rows created this pass.
    # Otherwise a later synchronize would reapply stale client-state through
    # v2.4 revalidation and undo an operator edit.
    enrolled_names = _bootstrap_seed_names(root)
    enrolled_names.update(str(row[0]).lower() for row in plane_db.conn.execute(
        "SELECT name FROM agent_remote_services WHERE enrollment_seed = 1"))
    if not detect_server_reachable(plane_db, root):
        return {
            "status": "OFFLINE",
            "updated": len(projected),
            "projected": len(projected),
        }
    import drlink_mgmt_sync as mgmt

    # Always refresh catalog when a live management path exists.
    # A management failure must not wipe desired state, but it must not
    # report SYNCHRONIZED either.
    catalog_error = ""
    reconciliation_error = ""
    try:
        if mgmt.use_live_mgmt_path(root or getattr(plane_db, "root", None)):
            sync_agent_catalog_from_server(plane_db, root=root)
    except Exception as exc:
        catalog_error = str(exc).strip()

    def _finish(result: dict) -> dict:
        error = catalog_error or reconciliation_error
        if not error:
            return result
        out = dict(result)
        if str(out.get("status") or "").upper() == "SYNCHRONIZED":
            out["status"] = "DEGRADED"
        if not str(out.get("runtime_error") or "").strip():
            out["runtime_error"] = error
        return out

    # Signed Server re-verification is not a request to replace the entire
    # FRP generation. First try an immutable, verified-runtime heartbeat. The
    # Server response must confirm every existing endpoint and status; an
    # omitted/revoked/reallocated service falls through to full reconciliation.
    # This path never trusts persisted HEALTHY alone and never upgrades a
    # missing proxy without current-process evidence.
    if server_verification_only and not force_runtime and not projected and not catalog_error:
        try:
            import drlink_v24_runtime as runtime

            if mgmt.use_live_mgmt_path(root or getattr(plane_db, "root", None)):
                snapshot_rows = [row for row in plane_db.conn.execute(
                    "SELECT * FROM agent_remote_services WHERE delete_pending = 0"
                )]
                claims = []
                stable = bool(snapshot_rows)
                degraded = []
                promotable = set()
                orphan_keys = set()
                for row in snapshot_rows:
                    enabled = bool(row["enabled"])
                    status = str(row["status"] or "").upper()
                    service_reason = _service_dependency_status(
                        plane_db, row["service_object"]
                    )
                    destination_reason = _destination_dependency_status(
                        plane_db, row["destination"], root=root,
                        destination_client_id=_row_get(row, "destination_client_id")
                    )
                    # In the order of the full reconciliation, which records it.
                    dependency_reason = destination_reason or service_reason
                    recorded_orphan = (
                        _is_recorded_dependency_orphan(row, dependency_reason)
                        and not runtime.desired_runtime_drift(plane_db, row["name"], root=root))
                    if (row["pending_allocation"]
                        or (enabled and row["endpoint_port"] is None)
                        or (not enabled and status != "DISABLED"
                            and not recorded_orphan)):
                        stable = False
                        break
                    # A dependency that went away changes the desired runtime
                    # structure and must fall through to the full fail-closed
                    # reconciliation once.
                    if recorded_orphan:
                        # S-025-F1: an orphan already recorded fail-closed is a
                        # stable DEGRADED state. Never delete or retarget it,
                        # never claim it to the Server, and never replay siblings
                        # for it: that cannot bring its dependency back, but it
                        # contends with an operator mutation on every round.
                        orphan_keys.add(str(row["name"]).lower())
                        degraded.append({
                            "name": row["name"],
                            "reason": dependency_reason,
                        })
                        continue
                    if dependency_reason:
                        stable = False
                        break
                    if _is_stale_service_dependency_orphan(row, service_reason):
                        # The Service Object is valid again: let the guarded
                        # full reconciliation clear the stale orphan state once.
                        stable = False
                        break
                    # An online catalog edit (for example a Service Object port)
                    # leaves the installed target stale. Re-verifying that stale
                    # target can never converge, so apply it with the full,
                    # guarded reconciliation instead of reporting DEGRADED.
                    if enabled and runtime.desired_runtime_drift(
                            plane_db, row["name"], root=root):
                        stable = False
                        break
                    claim_status = status
                    claim_reason = str(row['reason'] or '')
                    if enabled:
                        live_status, live_reason = runtime.verified_remote_service_status(
                            plane_db, row["name"], root=root,
                            allow_unverified=status == "DEGRADED")
                        if status == "HEALTHY":
                            if not row["runtime_verified"]:
                                stable = False
                                break
                            if live_status == 'DEGRADED':
                                # Management presence may survive loss of the
                                # independent FRP transport. Report that loss
                                # without replaying healthy sibling proxies.
                                claim_status = 'DEGRADED'
                                claim_reason = live_reason or 'Runtime verification is missing.'
                                degraded.append({'name': row['name'], 'reason': claim_reason})
                            elif live_status != 'HEALTHY':
                                stable = False
                                break
                        elif status == "DEGRADED":
                            # Keep a missing proxy DEGRADED without restarting
                            # unrelated verified services on each heartbeat.
                            if row["runtime_verified"]:
                                stable = False
                                break
                            if live_status == "HEALTHY":
                                # A recovered proxy can be promoted only after
                                # the Server acknowledges its current endpoint.
                                claim_status = "HEALTHY"
                                promotable.add(str(row["name"]).lower())
                            elif live_status == "DEGRADED":
                                degraded.append({
                                    "name": row["name"],
                                    "reason": str(row["reason"] or ""),
                                })
                            else:
                                stable = False
                                break
                        else:
                            stable = False
                            break
                    claims.append({
                        "name": row["name"],
                        "status": claim_status,
                        "reason": "" if claim_status == "HEALTHY" else claim_reason,
                        "runtime_verified": enabled and claim_status == "HEALTHY",
                        "endpoint_port": row["endpoint_port"],
                    })
                if stable:
                    if claims:
                        acknowledged = mgmt.report_remote_service_status_on_server(
                            root=root or getattr(plane_db, "root", None),
                            services=claims,
                        )
                    else:
                        acknowledged = {"services": []}
                    returned = acknowledged.get("services") if isinstance(acknowledged, dict) else None
                    by_name = {
                        str(item.get("name") or "").lower(): item
                        for item in (returned or []) if isinstance(item, dict)
                    }
                    verified = len(by_name) == len(claims)
                    claims_by_name = {
                        str(claim["name"]).lower(): claim for claim in claims
                    }
                    for original in snapshot_rows:
                        key = str(original["name"]).lower()
                        if key in orphan_keys:
                            latest_orphan = plane_db.conn.execute(
                                "SELECT * FROM agent_remote_services "
                                "WHERE name=? COLLATE NOCASE AND delete_pending=0",
                                (original["name"],),
                            ).fetchone()
                            if (latest_orphan is None
                                    or tuple(latest_orphan) != tuple(original)):
                                verified = False
                                break
                            continue
                        item = by_name.get(key)
                        claim = claims_by_name[key]
                        enabled = bool(original["enabled"])
                        current = plane_db.conn.execute(
                            "SELECT * FROM agent_remote_services "
                            "WHERE name=? COLLATE NOCASE AND delete_pending=0",
                            (original["name"],),
                        ).fetchone()
                        if (item is None or current is None
                            or tuple(current) != tuple(original)
                            or str(item.get("status") or "").upper()
                                != claim["status"]
                            or bool(item.get("runtime_verified"))
                                != bool(claim["runtime_verified"])
                            or item.get("endpoint_port") != original["endpoint_port"]
                            or int(item.get("pending_allocation") or 0)
                                != int(original["pending_allocation"] or 0)
                            or (enabled and runtime.verified_remote_service_status(
                                plane_db, original["name"], root=root,
                                allow_unverified=key in promotable)[0]
                                != claim["status"])):
                            verified = False
                            break
                    # Reconcile authoritative endpoint/verification projections
                    # even if a fresh Server reply reveals missing ownership.
                    _reconcile_agent_from_server_status(
                        plane_db, acknowledged,
                        expected_rows={
                            str(row["name"]).lower(): tuple(row)
                            for row in snapshot_rows
                        },
                    )
                    # Only destination corrections (not ordinary Server ACK
                    # metadata/status convergence) invalidate the old FRP
                    # generation and require full runtime apply. Preserve the
                    # lightweight status-only path for legitimate DEGRADED
                    # proxy observations and known unreachable services.
                    route_changed = False
                    for old_row in snapshot_rows:
                        latest = plane_db.conn.execute(
                            "SELECT destination,destination_client_id FROM "
                            "agent_remote_services WHERE name=? COLLATE NOCASE",
                            (old_row["name"],),
                        ).fetchone()
                        if (latest is None
                                or latest["destination"] != old_row["destination"]
                                or latest["destination_client_id"]
                                   != old_row["destination_client_id"]):
                            route_changed = True
                            break
                    if verified and not route_changed:
                        for name in promotable:
                            _transition_agent_remote_service(
                                plane_db, name, "HEALTHY", "",
                                updates={"runtime_verified": 1, "updated_at": utc_now_iso()},
                                expected={"delete_pending": 0})
                        if promotable:
                            _commit_if_autonomous(plane_db)
                        return _finish({
                            "status": "DEGRADED" if degraded else "SYNCHRONIZED",
                            "updated": 0,
                            "no_change": True,
                            "affected": degraded,
                        })
        except Exception as exc:
            # Auth/transport/runtime problems cannot be a silent PASS; execute
            # the normal fail-closed synchronization and recovery path below.
            _LOG.warning("Fast Remote Service reconciliation failed (%s); entering full recovery",
                         type(exc).__name__)
            pass

    # Full reconciliation may demote Server runtime verification before the
    # runtime generation is re-applied. Commit the same fail-closed state on
    # Agent first so public readers can never observe Agent HEALTHY while the
    # authoritative Server is already DEGRADED.
    # An explicit synchronize of services whose LIVE verification still holds
    # changes nothing at runtime. Demoting them first (DEGRADED/rv=0 mirrored to
    # the Server) only manufactured a ~150 ms false HEALTHY->DEGRADED->HEALTHY
    # flap. Hold HEALTHY while the live proof holds; every other case, and any
    # runtime generation that really changes, still fails closed first.
    hold_verified = bool(
        not force_runtime and not catalog_error and not projected
        and _agent_runtime_live_verified(plane_db, root=root)
    )
    if not hold_verified:
        _demote_agent_runtime_for_reverification(plane_db)

    updated = 0
    # Defer runtime restarts to a single apply at the end of this synchronize. The scope is held
    # across network I/O, so it must not own a SQLite write transaction.
    with plane_db.batch(transactional=False):
        # Process delete_pending tombstones
        for row in list(
            plane_db.conn.execute("SELECT * FROM agent_remote_services WHERE delete_pending = 1")
        ):
            try:
                unset_remote_service_agent(plane_db, row["name"], root=root, server_reachable=True)
            except ControlPlaneError as exc:
                brief = _brief_error(exc)
                reconciliation_error = reconciliation_error or brief
                _transition_agent_remote_service(
                    plane_db, row["name"], "DEGRADED", brief,
                    updates={"runtime_verified": 0, "updated_at": utc_now_iso()})
                _commit_if_autonomous(plane_db)
            updated += 1
        # Revalidate + activate remaining services
        for row in list(
            plane_db.conn.execute("SELECT * FROM agent_remote_services WHERE delete_pending = 0")
        ):
            # Bootstrap names are seeds. An existing or just-seeded row is
            # authoritative and must not be rewritten from client-state.
            # Only a Port that the Server took back has to be asked for again.
            if str(row["name"] or "").strip().lower() in enrolled_names and not row["pending_allocation"]:
                updated += 1
                continue
            svc_name = row["service_object"]
            dest_reason = _destination_dependency_status(
                plane_db,
                row["destination"],
                root=root,
                destination_client_id=_row_get(row, "destination_client_id"),
            )
            svc_reason = _service_dependency_status(plane_db, svc_name)
            if (
                svc_reason
                and "missing or invalid" in svc_reason
                and not catalog_error
            ):
                # F019: a single Agent catalog read can race an authoritative
                # Server Service Object update. Before demoting a previously
                # published Fixed TCP endpoint, fetch the signed Server
                # catalog once more. A genuinely deleted object remains
                # missing and still fails closed; never use stale Agent
                # cache as proof of permission or dependency validity.
                try:
                    if mgmt.use_live_mgmt_path(root or getattr(plane_db, "root", None)):
                        sync_agent_catalog_from_server(plane_db, root=root)
                        svc_reason = _service_dependency_status(plane_db, svc_name)
                except Exception as exc:
                    catalog_error = str(exc).strip() or "Authoritative catalog recheck failed"
            reason = dest_reason or svc_reason
            if reason:
                _mark_dependency_degraded(plane_db, row, reason)
                updated += 1
                continue
            # Re-apply to allocate pending endpoints / refresh HEALTHY
            try:
                reapplied = set_remote_service_agent(
                    plane_db,
                    row["name"],
                    destination=row["destination"],
                    service=row["service_object"],
                    enabled=bool(row["enabled"]),
                    oneshot=True,
                    root=root,
                    server_reachable=True,
                    reconcile_existing=True,
                    preserve_verified=hold_verified,
                )
                if reapplied.get("skipped"):
                    # One bounded retry uses fresh operator intent after a
                    # catalog-read race; deleted rows remain update-only.
                    set_remote_service_agent(
                        plane_db, row["name"], oneshot=True, root=root,
                        server_reachable=True, reconcile_existing=True,
                        preserve_verified=hold_verified,
                    )
            except ControlPlaneError as exc:
                brief = _brief_error(exc)
                reconciliation_error = reconciliation_error or brief
                _transition_agent_remote_service(
                    plane_db, row["name"], "DEGRADED", brief,
                    updates={"runtime_verified": 0, "updated_at": utc_now_iso()})
                _commit_if_autonomous(plane_db)
            updated += 1

    # C-014: an otherwise valid signed catalog response can race Server
    # catalog mutation and temporarily omit the Service Object backing an
    # enrollment-seed Remote Service. Replacing the Agent catalog with that
    # one snapshot makes runtime projection drop the already-verified seed
    # proxy and forces a false DEGRADED result even while traffic is healthy.
    # Re-read the signed catalog once before runtime projection. A genuinely
    # deleted/missing Service Object is still absent on the second response
    # and remains fail-closed in apply_agent_runtime.
    if not catalog_error:
        try:
            live_catalog = mgmt.use_live_mgmt_path(
                root or getattr(plane_db, "root", None)
            )
        except Exception:
            live_catalog = False
        if live_catalog:
            seed_dependency_missing = False
            for seed_row in plane_db.conn.execute(
                "SELECT service_object FROM agent_remote_services "
                "WHERE enrollment_seed = 1 AND enabled = 1 "
                "AND delete_pending = 0"
            ):
                seed_reason = _service_dependency_status(
                    plane_db, seed_row["service_object"]
                )
                if seed_reason and "missing or invalid" in seed_reason:
                    seed_dependency_missing = True
                    break
            if seed_dependency_missing:
                try:
                    sync_agent_catalog_from_server(plane_db, root=root)
                except Exception as exc:
                    catalog_error = (
                        str(exc).strip()
                        or "Authoritative enrollment catalog recheck failed"
                    )

    # Lifecycle boundary: prior verification is stale until apply_agent_runtime
    # succeeds. Clear before the pre-apply push so reconnect cannot replay it.
    if hold_verified:
        # A service that was reconciled just now is not verified before the runtime is applied.
        _demote_agent_runtime_for_reverification(plane_db, unverified_only=True)
    if hold_verified and (
        catalog_error
        or not _agent_runtime_live_verified(plane_db, root=root)
    ):
        # The proof was lost or something changed during reconciliation: fail
        # closed now, exactly as the non-hold path would have done up front.
        hold_verified = False
        _demote_agent_runtime_for_reverification(plane_db)
    if not hold_verified:
        _invalidate_agent_remote_service_runtime_verification(plane_db)
    # Reconcile endpoint ownership with Server before runtime projection so a
    # stale Agent claim cannot keep advertising or activating a revoked port.
    _push_agent_remote_service_status(plane_db, root=root)
    # Final runtime reconciliation for all desired services.
    try:
        import drlink_v24_runtime as runtime

        def _fail_closed_before_regeneration():
            _demote_agent_runtime_for_reverification(plane_db)
            _push_agent_remote_service_status(plane_db, root=root)

        applied = runtime.apply_agent_runtime(
            plane_db, root=root, force_reapply=force_runtime,
            before_generation_change=(
                _fail_closed_before_regeneration if hold_verified else None
            ),
        )
        if not applied.get("ok") and not applied.get("skipped"):
            runtime.mark_runtime_status(
                plane_db, ok=False, reason=applied.get("error") or "Runtime activation failed"
            )
            _push_agent_remote_service_status(plane_db, root=root)
            affected = _collect_degraded_remote_services(plane_db)
            return _finish({
                "status": "DEGRADED",
                "updated": updated,
                "affected": affected,
                "runtime_error": applied.get("error") or "Runtime activation failed",
            })
        # skipped=True is the DRLINK_SKIP_ACTIVATION unit-test shortcut. Runtime
        # success is necessary but not sufficient for public HEALTHY: promote
        # Agent and Server as a two-phase operation below.
    except Exception as exc:
        _push_agent_remote_service_status(plane_db, root=root)
        affected = _collect_degraded_remote_services(plane_db)
        return _finish({
            "status": "DEGRADED",
            "updated": updated,
            "affected": affected,
            "runtime_error": str(exc),
        })
    try:
        # Two-phase HEALTHY promotion. Keep the last committed Agent state
        # DEGRADED while staging local verified rows in a private transaction;
        # send those verified claims to Server; only after the authenticated
        # Server ACK succeeds commit Agent HEALTHY. External read-only clients
        # therefore see DEGRADED until Server is already HEALTHY.
        plane_db.conn.execute("BEGIN IMMEDIATE")
        # This block owns and explicitly commits the surrounding transaction.
        # A nested batch savepoint would be erased by that COMMIT and its
        # context manager would then release a savepoint that no longer exists.
        with plane_db.batch(transactional=False):
            try:
                runtime.mark_runtime_status(plane_db, ok=True)
                _push_agent_remote_service_status(
                    plane_db, root=root, require_ack=True
                )
                plane_db.conn.execute("COMMIT")
            except Exception:
                if plane_db.conn.in_transaction:
                    plane_db.conn.execute("ROLLBACK")
                raise
    except Exception as exc:
        # Runtime may already be serving traffic, but HEALTHY is a cross-surface
        # claim. If the authoritative Server cannot acknowledge it after the
        # bounded idempotent retry, keep the Agent fail-closed until the
        # lifecycle worker can verify and retry the projection.
        ack_error = "Runtime applied locally but Server acknowledgement failed: %s" % exc
        runtime.mark_runtime_status(plane_db, ok=False, reason=ack_error)
        # Best effort: if the failed HEALTHY response actually committed on the
        # Server, immediately project the local DEGRADED state back as well.
        _push_agent_remote_service_status(plane_db, root=root)
        affected = _collect_degraded_remote_services(plane_db)
        return _finish({
            "status": "DEGRADED",
            "updated": updated,
            "affected": affected,
            "runtime_error": ack_error,
        })
    affected = _collect_degraded_remote_services(plane_db)
    return _finish({
        "status": "DEGRADED" if affected else "SYNCHRONIZED",
        "updated": updated,
        "affected": affected,
    })


def allocate_endpoint_port(plane_db, client_id: str, service_name: str, pool_class: str) -> int:
    """Allocate an endpoint for local/test paths.

    Production online allocation must go through the FRP Allocator registry.
    This helper still consults any local registry projection and OS bind state
    so unit tests and offline-adjacent paths cannot ignore legacy ports.
    """
    with _ENDPOINT_ALLOC_LOCK:
        used = {r[0] for r in plane_db.conn.execute("SELECT public_port FROM port_reservations WHERE released = 0")}
        used |= {
            r[0]
            for r in plane_db.conn.execute(
                "SELECT public_port FROM published_services WHERE public_port IS NOT NULL AND released = 0"
            )
        }
        # Merge authoritative registry used ports when present under the plane root.
        root = getattr(plane_db, "root", None)
        base = Path(root) if root else Path("/")
        for rel in (
            "var/lib/drlink/runtime/client-inventory.json",
            "var/lib/drlink/registry.json",
        ):
            path = base / rel
            if not path.is_file():
                continue
            try:
                state = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(state, dict):
                continue
            for item in state.get("reserved") or []:
                try:
                    used.add(int(item))
                except (TypeError, ValueError):
                    pass
            for client in (state.get("clients") or {}).values():
                if not isinstance(client, dict):
                    continue
                for svc in (client.get("services") or {}).values():
                    if not isinstance(svc, dict):
                        continue
                    try:
                        port = int(svc.get("remote_port"))
                    except (TypeError, ValueError):
                        continue
                    used.add(port)
        protected = set()
        try:
            import frp_infrastructure_ports as infra

            cfg_path = base / "etc/drlink/config.json"
            cfg = {}
            if cfg_path.is_file():
                try:
                    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    cfg = {}
            protected = set(infra.infrastructure_ports(cfg if isinstance(cfg, dict) else {}))
            if pool_class == "fixed-tcp":
                start, end = infra.tcp_relay_port_range(cfg if isinstance(cfg, dict) else {})
            else:
                start, end = infra.service_port_range(cfg if isinstance(cfg, dict) else {})
        except Exception:
            start, end = (
                (FIXED_PORT_START, FIXED_PORT_END)
                if pool_class == "fixed-tcp"
                else (NORMAL_PORT_START, NORMAL_PORT_END)
            )

        def _os_free(port: int) -> bool:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", int(port)))
                return True
            except OSError:
                return False
            finally:
                s.close()

        for port in range(int(start), int(end) + 1):
            if port in used or port in protected:
                continue
            if not _os_free(port):
                continue
            with plane_db.batch():
                reserve_public_port(plane_db.conn, port, client_id, "", service_name)
            if not getattr(plane_db, "_batch_mode", False):
                _commit_if_autonomous(plane_db)
            return port
        label = "Fixed TCP" if pool_class == "fixed-tcp" else "Remote Service"
        raise ControlPlaneError(
            "ERROR:\nNo %s ports are available.\n\nNo changes were applied." % label
        )


def pending_web_agent_record(plane_db, name):
    from drlink_mgmt_sync import cached_pending_web_publications
    return next((row for row in cached_pending_web_publications(plane_db)
                 if row["name"].casefold() == name.casefold()),None)


def observe_pending_web_agent_records(plane_db, *, read_catalog=None):
    """Read current authenticated reservations without modifying the local catalog.

    Older/unavailable Servers are not evidence that cached reservations were
    removed. Authentication, TLS and malformed responses are not offline
    fallbacks. Preserve the ordinary offline catalog when no live path exists.

    ``read_catalog`` lets one CLI invocation share a single signed catalog read
    with its management-identity check; it must raise the same errors.
    """
    import drlink_mgmt_sync as mgmt
    cached = mgmt.cached_pending_web_publications(plane_db)
    if not mgmt.use_live_mgmt_path(plane_db.root):
        return cached
    try:
        catalog = (read_catalog or (lambda: mgmt.fetch_server_catalog(root=plane_db.root)))()
    except mgmt.MgmtUnavailableError:
        return cached
    if "pendingWebPublicationCAS" not in catalog:
        return cached
    _,records = mgmt.pending_web_catalog_records(catalog)
    return records


def resolve_agent_pending_web_for_edit(plane_db,name):
    """Route an unseen Server-side FQDN to its reviewed lifecycle, not Port CRUD.

    A cached reservation remains an observed identity even if the Server has
    changed it; the write path owns CAS and stale-cache rejection. A local
    legacy row remains Port intent; its normal management path handles conflicts.
    """
    cached=pending_web_agent_record(plane_db,name)
    if cached is not None:
        return cached
    if plane_db.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name=? COLLATE NOCASE",(name,)).fetchone():
        return None
    return next((row for row in observe_pending_web_agent_records(plane_db)
                 if row["name"].casefold()==name.casefold()),None)


def change_pending_web_agent(plane_db, name, fields, *, cancel=False, observed=None, reviewed=None, selector_review=None,
                             prior_selector_review=None, _bundle_effect=False, expected_hostname=None):
    """Online-only reservation changes, isolated from legacy Agent runtime."""
    import drlink_mgmt_sync as mgmt
    import drlink_v24_runtime as runtime
    from frp_control_locks import ExclusiveFileLock, LockTimeout
    from frp_hostname import WEB_ORIGIN_FIELDS, WEB_ORIGIN_CLI_FIELDS
    name = validate_public_name(name,"Remote Service name")
    root = plane_db.root
    if not _agent_synchronize_lock_held():
        if plane_db.conn.in_transaction:
            raise ControlPlaneError("Pending FQDN requires the Agent synchronization guard before a database transaction")
        try:
            with ExclusiveFileLock(runtime._client_state_path(root).with_name("client-synchronize.lock"),
                                   timeout=float(os.environ.get("DRLINK_SYNCHRONIZE_LOCK_TIMEOUT") or 180)):
                previous_depth = _agent_synchronize_lock_enter()
                try:
                    return change_pending_web_agent(plane_db, name, fields,
                        cancel=cancel, observed=observed, reviewed=reviewed, selector_review=selector_review,
                        prior_selector_review=prior_selector_review, _bundle_effect=_bundle_effect,
                        expected_hostname=expected_hostname)
                finally:
                    _agent_synchronize_lock_restore(previous_depth)
        except LockTimeout as exc:
            raise ControlPlaneError("Another Agent synchronization is in progress. Retry after it finishes.") from exc
    if _bundle_effect and (not plane_db.conn.in_transaction or not getattr(plane_db, "_batch_mode", False)
                           or reviewed is None):
        raise ControlPlaneError("Pending FQDN Bundle requires a reviewed batch transaction")
    if plane_db.conn.execute("SELECT 1 FROM agent_remote_services WHERE name=? COLLATE NOCASE",(name,)).fetchone():
        raise ControlPlaneError("Existing port Remote Service requires reviewed migration")
    catalog = mgmt.fetch_server_catalog(root=root)
    epoch,records = mgmt.pending_web_catalog_records(catalog)
    current = next((row for row in records if row["name"].casefold()==name.casefold()),None)
    if reviewed is not None:
        actual = (epoch, current["id"] if current else None,
                  current["generation"] if current else None)
        if actual != reviewed:
            mgmt.refresh_pending_web_projection(plane_db,catalog)
            raise ControlPlaneError("PUBLICATION_CONFLICT: FQDN changed after review")
    cached = observed if cancel else pending_web_agent_record(plane_db,name)
    if cached and (current is None or any(cached[key]!=current[key] for key in ("id","generation","server_epoch"))):
        mgmt.refresh_pending_web_projection(plane_db,catalog)
        raise ControlPlaneError("PUBLICATION_CONFLICT: pending FQDN changed; review show remote-service before retry")
    if any(str(row.get("name","")).casefold()==name.casefold()
           for row in catalog.get("ownedRemoteServices",[])):
        raise ControlPlaneError("Existing port Remote Service requires reviewed migration")
    expected = {"id":current["id"],"generation":current["generation"]} if current else {"id":None,"generation":None}
    prior_selector = None
    if _bundle_effect and current:
        _pending_web_restore_fields(current)
        prior_selector = mgmt.pending_web_selector_review(catalog,current["destination"],current["service"])
        if prior_selector_review != prior_selector or type(catalog.get("pendingWebPriorSelectorCAS")) is not int or catalog["pendingWebPriorSelectorCAS"] != 1:
            raise ControlPlaneError("PUBLICATION_CONFLICT: prior FQDN selector changed or Server lacks atomic prior review")
        if current["hostname_intent"] == "auto" and (type(catalog.get("pendingWebAssignedHostname")) is not int
                                                      or catalog["pendingWebAssignedHostname"] != 1):
            raise ControlPlaneError("Server cannot restore the existing automatic FQDN; no changes applied")
    try:
        if cancel:
            if not current or not cached:
                raise ControlPlaneError("No observed pending FQDN reservation to cancel")
            result = mgmt.cancel_pending_web_on_server(root=root,name=name,
                expected_publication_version=expected,expected_server_epoch=epoch,expected_prior_selector=prior_selector,
                origin_contract=any(k in current for k in WEB_ORIGIN_FIELDS))
        else:
            prior = current or {}
            if not current and any(key not in fields for key in ("service","enabled")):
                raise ControlPlaneError("New FQDN requires service and enabled|disabled; destination defaults to this-host")
            if fields.get("publication","fqdn") != "fqdn":
                raise ControlPlaneError(MOVE_TO_PORT_ON_SERVER % (name, name))
            destination = fields.get("destination",prior.get("destination","this-host"))
            service = fields.get("service",prior.get("service"))
            actual_selector = mgmt.pending_web_selector_review(catalog,destination,service)
            if selector_review is not None and selector_review != actual_selector:
                raise ControlPlaneError("PUBLICATION_CONFLICT: FQDN selector changed after review")
            origin={k:fields[v] for k,v in WEB_ORIGIN_CLI_FIELDS.items() if v in fields}
            result = mgmt.reserve_pending_web_on_server(root=root,name=name,
                destination=destination, service=service, expected_selector=actual_selector,
                expected_prior_selector=prior_selector,origin_fields=origin or None,
                origin_contract=bool(origin) or any(k in prior for k in WEB_ORIGIN_FIELDS),
                enabled=(fields["enabled"]=="yes") if "enabled" in fields else prior["desired_enabled"],
                expected_publication_version=expected,expected_server_epoch=epoch,
                # An older Server cannot hold on to the name of the Review.
                **({"expected_hostname":expected_hostname} if expected_hostname and catalog.get("pendingWebExpectedName") == 1 else {}),
                **{wire:fields[key] for key,wire in (("application","application"),("hostname","hostname"),
                   ("public-scheme","public_scheme"),("tls","tls_mode"),("assigned-hostname","assigned_hostname")) if key in fields})
    except mgmt.MgmtAmbiguousWriteError:
        if _bundle_effect:
            _record_agent_mgmt_effect(plane_db, {"op":"ambiguous-web","name":name,"root":root})
        raise
    except ControlPlaneError as exc:
        taken = re.search(r"The hostname \S+ was taken meanwhile\. This service would get (\S+) now\. Review it again", str(exc))
        if taken:
            raise WebNameChanged(taken.group(0), taken.group(1)) from exc
        raise
    if _bundle_effect:
        acknowledged = _record_pending_web_ack(plane_db, name, epoch, current, result, cancel=cancel, prior_selector=prior_selector)
    try:
        refreshed = mgmt.fetch_server_catalog(root=root)
        refreshed_epoch, refreshed_records = mgmt.pending_web_catalog_records(refreshed)
        if _bundle_effect:
            projected = next((r for r in refreshed_records if r["name"].casefold() == name.casefold()), None)
            if (refreshed_epoch != epoch or _pending_web_version(projected) !=
                    (acknowledged or _pending_web_version(None))):
                raise ControlPlaneError("PUBLICATION_CONFLICT: FQDN changed after acknowledgment")
        mgmt.refresh_pending_web_projection(plane_db,refreshed)
    except (ControlPlaneError,OSError,ValueError) as exc:
        raise ControlPlaneError("Server acknowledged the pending FQDN change; local projection refresh failed. Synchronize before retrying.") from exc
    return result


def set_remote_service_agent(
    plane_db,
    name: str,
    *,
    destination: Optional[str] = None,
    service: Optional[str] = None,
    enabled: Optional[bool] = None,
    public_hostname: Optional[str] = None,
    oneshot: bool = False,
    root: Optional[str] = None,
    server_reachable: bool = True,
    reconcile_existing: bool = False,
    preserve_verified: bool = False,
    _local_validation: bool = False,
    managed_request: Optional[dict] = None,
    allow_legacy_hostname_restore: bool = False,
    expected_definition=_UNREVIEWED_REMOTE_SERVICE,
    new_objects=(),
) -> dict:
    """``expected_definition`` is what ``agent_service_definition`` gave for a Review. ``new_objects`` (see
    ``create_new_objects``) are stored in the transaction of the service: when it is refused, none is left."""
    name = validate_public_name(name, "Remote Service name")
    # Bundle previews execute local CRUD in a rollback-only savepoint. They
    # must not wait on or create the live management lock. This exemption
    # cannot authorize network writes or runtime activation.
    if _local_validation and (server_reachable or reconcile_existing
            or not getattr(plane_db, "_batch_mode", False)
            or not plane_db.conn.in_transaction):
        raise ControlPlaneError("Local Agent validation requires an offline batch transaction")
    if not _local_validation and not reconcile_existing and not _agent_synchronize_lock_held():
        import drlink_v24_runtime as runtime
        from frp_control_locks import ExclusiveFileLock, LockTimeout

        actual_root = root if root is not None else getattr(plane_db, "root", None)
        lock_path = runtime._client_state_path(actual_root).with_name("client-synchronize.lock")
        timeout = float(os.environ.get("DRLINK_SYNCHRONIZE_LOCK_TIMEOUT") or 180)
        try:
            with ExclusiveFileLock(lock_path, timeout=timeout):
                previous_lock_depth = _agent_synchronize_lock_enter()
                try:
                    return set_remote_service_agent(
                        plane_db,
                        name,
                        destination=destination,
                        service=service,
                        enabled=enabled,
                        public_hostname=public_hostname,
                        oneshot=oneshot,
                        root=root,
                        server_reachable=server_reachable,
                        reconcile_existing=False,
                        managed_request=managed_request,
                        allow_legacy_hostname_restore=allow_legacy_hostname_restore,
                        expected_definition=expected_definition,
                        new_objects=new_objects,
                    )
                finally:
                    _agent_synchronize_lock_restore(previous_lock_depth)
        except LockTimeout as exc:
            raise ControlPlaneError(
                "ERROR:\nAnother Agent synchronization is already in progress.\n\n"
                "Retry after it finishes.\n\nNo changes were applied."
            ) from exc

    _refuse_other_definition(plane_db, name, expected_definition)
    # The Server that asks for a Port of a service with a hostname has taken it from the list; the copy here may be older.
    if managed_request is None and pending_web_agent_record(plane_db,name):
        raise ControlPlaneError("Pending FQDN must use the online web publication workflow")
    identity = load_agent_identity(root)
    host_name = identity.get("hostname") or identity.get("label") or "this-host"
    existing = plane_db.conn.execute(
        "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE ORDER BY rowid", (name,)
    ).fetchone()
    if existing is not None:
        name = existing["name"]     # another letter case is the same name
    for item in new_objects or ():
        if not item.get("reuse"):
            _refuse_existing(plane_db, item["kind"], item["name"])
    from frp_hostname import normalize_public_hostname_change, preserve_stored_public_hostname
    try:
        desired_hostname = normalize_public_hostname_change(
            existing["public_hostname"] if existing else None,
            public_hostname,
        )
    except ValueError as exc:
        if not allow_legacy_hostname_restore:
            raise ControlPlaneError(str(exc)) from exc
        desired_hostname = preserve_stored_public_hostname(public_hostname)
    if reconcile_existing and (existing is None or int(existing["delete_pending"] or 0)):
        # F024: a synchronizer's stale iteration row does not authorize a
        # CREATE after the operator has deleted it. Only an explicit public
        # set remote-service / Bundle apply may create a new desired row.
        return {"operation": "skipped", "skipped": True, "reason": "Remote Service no longer exists"}
    if reconcile_existing:
        # A lifecycle iteration row is only a scheduling hint. Re-read operator
        # intent here instead of replaying its possibly stale disabled state.
        destination = existing["destination"]
        service = existing["service_object"]
        enabled = bool(existing["enabled"])
        desired_hostname = existing["public_hostname"]

    intent_fields = ("destination", "destination_client_id", "service_object",
                     "enabled", "public_hostname", "endpoint_port", "delete_pending", "updated_at")

    def reconciliation_intent_changed():
        if not reconcile_existing:
            return False
        current = plane_db.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE",
            (name,),
        ).fetchone()
        # Catalog I/O can race an operator edit as well as deletion. Do not
        # publish the pre-refresh intent over a newer committed definition.
        return current is None or bool(current["delete_pending"]) or any(
            _row_get(current, field) != _row_get(existing, field) for field in intent_fields
        )

    if oneshot and existing is None:
        if destination is None:
            destination = "this-host"
        missing = []
        if service is None:
            missing.append("service")
        if enabled is None:
            missing.append("enabled|disabled")
        if missing:
            raise ControlPlaneError(
                "ERROR:\nRemote Service is incomplete.\n\nMissing:\n%s\n\nNo changes were applied."
                % ("\n".join("  %s" % m for m in missing))
            )
    dest = destination if destination is not None else (existing["destination"] if existing else None)
    svc_name = service if service is not None else (existing["service_object"] if existing else None)
    en = enabled if enabled is not None else (bool(existing["enabled"]) if existing else True)
    if dest is None or svc_name is None:
        raise ControlPlaneError("Interactive Remote Service wizard requires a TTY session")

    # Refresh synchronized Managed Host inventory before binding/resolving so
    # runtime targets follow current hostname/address for a stable client_id.
    import drlink_mgmt_sync as mgmt

    if server_reachable:
        try:
            if mgmt.use_live_mgmt_path(root):
                sync_agent_catalog_from_server(plane_db, root=root)
        except mgmt.MgmtUnavailableError:
            # No remote write has been attempted. Use the existing offline
            # desired-state queue when the frontend is up but its backend is down.
            server_reachable = False
        except mgmt.MgmtAuthError:
            raise

    if pending_web_agent_record(plane_db,name):
        raise ControlPlaneError("Pending FQDN must use the online web publication workflow")

    if managed_request is not None and (not server_reachable or not mgmt.use_live_mgmt_path(root)):
        raise ControlPlaneError("Managed request requires current Server confirmation. No changes were applied.")

    # A catalog outage switches to offline queuing, but does not authorize
    # replaying reconciliation intent over an operator edit committed during I/O.
    if reconciliation_intent_changed():
        return {"operation": "skipped", "skipped": True,
                "reason": "Remote Service changed during synchronization"}

    # Resolve destination single-target
    dest_token = str(dest).strip()
    destination_client_id = None
    existing_dest_client_id = str(_row_get(existing, "destination_client_id") or "").strip() or None
    existing_dest_name = str(existing["destination"] if existing else "")
    self_machine_id = str(identity.get("machine_id") or "").strip() or None
    bound_inventory = None
    destination_identity_reason = None

    if dest_token.lower() in ("this-host", "this_host", "self"):
        dest_token = host_name
        relay = False
        target_mode = "self"
        target_host = "127.0.0.1"
        destination_client_id = self_machine_id
    else:
        # Preserve an existing immutable Managed Host bind unless the operator
        # explicitly changes the destination token to a different value.
        explicit_retarget = (
            destination is not None
            and existing is not None
            and existing_dest_client_id
            and dest_token.lower() != existing_dest_name.lower()
        )
        if existing_dest_client_id and not explicit_retarget:
            destination_client_id = existing_dest_client_id
            bound_inventory = _managed_host_inventory_by_client_id(plane_db, destination_client_id)
            if bound_inventory:
                dest_token = str(bound_inventory.get("name") or dest_token)
            elif not (self_machine_id and destination_client_id == self_machine_id):
                # External Managed Host bind with missing inventory remains fail-closed.
                # Self binds (destination_client_id == local machine_id) are valid without
                # a clients/catalog inventory row — e.g. offline-created this-host.
                destination_identity_reason = (
                    "Bound Managed Host destination (client_id=%s) is missing or invalid."
                    % destination_client_id[:12]
                )
        relay = True
        target_mode = "routed"
        target_host = dest_token
        # Validate single target (groups / CIDR / ordinary objects)
        grp = plane_db.get_object_group(dest_token) if hasattr(plane_db, "get_object_group") else None
        if grp is None:
            try:
                grp = plane_db.conn.execute(
                    "SELECT * FROM object_groups WHERE name = ? COLLATE NOCASE", (dest_token,)
                ).fetchone()
            except sqlite3.Error:
                grp = None
        if grp and destination_client_id is None:
            members = plane_db._expand_group_members(grp["id"], set())
            if len(members) != 1:
                raise ControlPlaneError(
                    "ERROR:\nRemote Service destination must resolve to a single target.\n\n"
                    "Network Group '%s' contains multiple targets.\n\n"
                    "No changes were applied." % dest_token
                )
            dest_token = members[0]["name"]
        obj = plane_db.get_object(dest_token) if hasattr(plane_db, "get_object") else None
        if obj and obj["type"] == "network" and destination_client_id is None:
            raise ControlPlaneError(
                "ERROR:\nRemote Service destination must resolve to a single target.\n\n"
                "CIDR Network Object '%s' is not allowed.\n\n"
                "No changes were applied." % dest_token
            )
        if destination_client_id is None:
            # Fresh bind / explicit retarget: resolve Managed Host by public name once.
            if obj and obj["type"] == "managed_endpoint":
                destination_client_id = _managed_host_client_id_from_name(plane_db, dest_token)
            else:
                catalog = _catalog_payload(plane_db, "network-object", dest_token)
                if catalog and str(catalog.get("type") or "").lower() == "managed_endpoint":
                    destination_client_id = (
                        str(catalog["client_id"]) if catalog.get("client_id") else None
                    )
                elif _catalog_payload(plane_db, "managed-host", dest_token):
                    destination_client_id = _managed_host_client_id_from_name(plane_db, dest_token)
            if destination_client_id:
                bound_inventory = _managed_host_inventory_by_client_id(
                    plane_db, destination_client_id
                )
                if bound_inventory:
                    dest_token = str(bound_inventory.get("name") or dest_token)

        if destination_client_id:
            if bound_inventory is None:
                bound_inventory = _managed_host_inventory_by_client_id(
                    plane_db, destination_client_id
                )
            if self_machine_id and destination_client_id == self_machine_id:
                relay = False
                target_mode = "self"
                target_host = "127.0.0.1"
                destination_identity_reason = None
            elif bound_inventory is None:
                relay = True
                target_mode = "routed"
                target_host = dest_token
                destination_identity_reason = destination_identity_reason or (
                    "Bound Managed Host destination (client_id=%s) is missing or invalid."
                    % destination_client_id[:12]
                )
            else:
                resolved, deg = _runtime_target_for_managed_host(
                    bound_inventory, _shares_address_with(plane_db, bound_inventory, root))
                relay = True
                target_mode = "routed"
                if resolved:
                    target_host = resolved
                else:
                    target_host = dest_token
                    destination_identity_reason = destination_identity_reason or deg
                dest_token = str(bound_inventory.get("name") or dest_token)
        elif obj and obj["type"] == "host":
            vals = plane_db._object_values(obj["id"])
            target_host = vals[0] if vals else dest_token
            relay = dest_token.lower() != host_name.lower()
            target_mode = "self" if not relay else "routed"
            if not relay:
                target_host = "127.0.0.1"
        elif obj and obj["type"] == "fqdn":
            vals = plane_db._object_values(obj["id"])
            target_host = vals[0] if vals else dest_token
            relay = True
            target_mode = "routed"
        else:
            # Allow literal hostname / IP when catalog has the object synchronized
            catalog = plane_db.conn.execute(
                "SELECT payload FROM agent_object_catalog WHERE kind = 'network-object' AND name = ? COLLATE NOCASE",
                (dest_token,),
            ).fetchone()
            catalog_vals = []
            catalog_type = ""
            if catalog:
                try:
                    payload = json.loads(catalog["payload"] or "{}")
                except (TypeError, ValueError):
                    payload = {}
                catalog_vals = [str(v) for v in (payload.get("values") or []) if v not in (None, "")]
                catalog_type = str(payload.get("type") or "").lower()
            if catalog_type == "managed_endpoint":
                # Name matched a Managed Host in catalog but client_id was missing —
                # fail closed rather than routing by mutable label.
                raise ControlPlaneError(
                    "ERROR:\nManaged Host destination '%s' has no immutable client identity.\n\n"
                    "Synchronize the Managed Host catalog and retry.\n\n"
                    "No changes were applied." % dest_token
                )
            if catalog_type == "network":
                raise ControlPlaneError(
                    "ERROR:\nRemote Service destination must resolve to a single target.\n\n"
                    "CIDR Network Object '%s' is not allowed.\n\n"
                    "No changes were applied." % dest_token
                )
            if catalog_vals:
                target_host = catalog_vals[0]
                relay = True
                target_mode = "routed"
            elif not obj and dest_token.lower() != host_name.lower():
                if (not server_reachable and not reconcile_existing and not allow_legacy_hostname_restore
                        and destination is not None
                        and dest_token.lower() != existing_dest_name.lower()):
                    raise ControlPlaneError(
                        "ERROR:\nThis Agent knows no Network Object or Managed Host '%s'.\n\n"
                        "An address or a hostname has to be a Network Object on the Server first. "
                        "The list on this Agent is as of its last contact with the Server.\n\n"
                        "No changes were applied." % dest_token)
                try:
                    target_host = str(ipaddress.ip_address(dest_token))
                except ValueError:
                    target_host = dest_token
                relay = True
                target_mode = "routed"
            else:
                relay = dest_token.lower() != host_name.lower()
                target_mode = "self" if not relay else "routed"
                target_host = dest_token if relay else "127.0.0.1"

    sobj = None
    catalog = plane_db.conn.execute(
        "SELECT payload FROM agent_object_catalog WHERE kind = 'service-object' AND name = ? COLLATE NOCASE",
        (svc_name,),
    ).fetchone()
    # After a successful Server catalog sync, Server Service Object definitions
    # outrank Agent-local seeds (ssh/http/...). Local seeds are fallback only.
    if catalog:
        try:
            sobj = json.loads(catalog["payload"] or "{}")
        except (TypeError, ValueError):
            sobj = None
    if not sobj:
        sobj = get_service_object(plane_db, svc_name)
    if not sobj:
        sobj = next((dict(item) for item in new_objects or () if item["kind"] == "service-object"
                     and item["name"].casefold() == str(svc_name).casefold()), None)
    if not sobj:
        raise ControlPlaneError(
            "ERROR:\nService Object '%s' is not available in the local synchronized catalog.\n\n"
            "No changes were applied.\n\n"
            "Create/synchronize the required Service Object and retry." % svc_name
        )
    stype = sobj["type"] if not isinstance(sobj, dict) else sobj.get("type")
    sport = int(sobj["port"] if not isinstance(sobj, dict) else sobj.get("port"))
    if stype == "udp":
        raise ControlPlaneError(
            "ERROR:\nService Object '%s' uses UDP.\n\n"
            "Remote Service supports TCP and Fixed TCP services only.\n\n"
            "No changes were applied." % svc_name
        )
    if get_service_group(plane_db, svc_name):
        raise ControlPlaneError(
            cli_error("Remote Service uses one Service Object, not a Service Group.")
        )
    pool_class = "fixed-tcp" if stype == "fixed-tcp" else "normal"
    if existing and existing["pool_class"] != pool_class:
        raise ControlPlaneError(
            "ERROR:\nThe Service type cannot be changed between standard TCP and Fixed TCP\n"
            "for an existing Remote Service.\n\n"
            "Delete and recreate the Remote Service.\n\n"
            "No changes were applied."
        )
    # Only existing desired-state Remote Services claim destination+service.
    # An offline deletion keeps a tombstone pending Server synchronization, but
    # that tombstone must not prevent the operator from assigning the same
    # destination+service to a new Remote Service. Disabled (not deleted)
    # services still reserve their mapping and remain duplicate-protected.
    if destination_client_id:
        dup = plane_db.conn.execute(
            "SELECT name FROM agent_remote_services WHERE destination_client_id = ? "
            "AND service_object = ? COLLATE NOCASE AND name != ? COLLATE NOCASE "
            "AND delete_pending = 0",
            (destination_client_id, svc_name, name),
        ).fetchone()
    else:
        dup = plane_db.conn.execute(
            "SELECT name FROM agent_remote_services WHERE destination = ? COLLATE NOCASE "
            "AND service_object = ? COLLATE NOCASE AND name != ? COLLATE NOCASE "
            "AND (destination_client_id IS NULL OR destination_client_id = '') "
            "AND delete_pending = 0",
            (dest_token, svc_name, name),
        ).fetchone()
    if dup:
        raise ControlPlaneError(
            "ERROR:\nA Remote Service already exists for:\n\n"
            "  Destination : %s\n"
            "  Service     : %s\n\n"
            "Existing Remote Service:\n  %s\n\n"
            "No changes were applied." % (dest_token, svc_name, dup["name"])
        )

    endpoint_host = str(existing['endpoint_host'] or '') if existing else ''
    try:
        import frp_server_config as scfg

        endpoint_host = scfg.resolve_public_endpoint_host(root=root, fallback="") or endpoint_host
    except Exception:
        endpoint_host = os.environ.get("DRLINK_HOST") or endpoint_host
    endpoint_host = endpoint_host or '-'
    endpoint_port = existing["endpoint_port"] if existing else None
    pending = 0
    status = "DISABLED" if not en else "DEGRADED"
    reason = "Runtime activation pending."
    client = None
    live_mgmt = False
    recorded_mgmt_effect = None
    target_host_for_runtime = target_host
    sport_for_runtime = sport

    destination_unreachable = False
    in_batch = bool(getattr(plane_db, "_batch_mode", False))

    if not en:
        status = "DISABLED"
        reason = DISABLED_OPERATOR_REASON

    if not server_reachable:
        if en:
            pending = 1 if endpoint_port is None else 0
            status = "DEGRADED"
            reason = "DRLink Server is currently unreachable."
    else:
        import drlink_mgmt_sync as mgmt

        live_mgmt = mgmt.use_live_mgmt_path(root)
        if live_mgmt:
            # Authoritative Server allocator — Agent must not mint online reservations.
            # Disabled services still upsert so immutable destination references remain
            # visible to Server retirement / dependency checks.
            try:
                # Refresh catalog so dependency generations stay current.
                sync_agent_catalog_from_server(plane_db, root=root)
                if reconciliation_intent_changed():
                    return {"operation": "skipped", "skipped": True,
                            "reason": "Remote Service changed during synchronization"}
                prev_mgmt = None
                if existing is not None:
                    prev_mgmt = _agent_remote_service_mgmt_snapshot(
                        plane_db, existing, root=root, host_name=host_name
                    )
                # Register compensation before the remote write. A transport
                # timeout can happen after the Server committed but before the
                # Agent received the response, so recording only after return
                # makes the write impossible to roll back truthfully.
                if prev_mgmt is None:
                    _record_agent_mgmt_create(plane_db, name, root=root)
                else:
                    effect = dict(prev_mgmt)
                    effect["op"] = "update-rs"
                    _record_agent_mgmt_effect(plane_db, effect)
                recorded_mgmt_effect = _agent_mgmt_effects(plane_db)[-1]
                remote = mgmt.upsert_remote_service_on_server(
                    root=root,
                    name=name,
                    destination=dest_token,
                    destination_client_id=destination_client_id,
                    service=svc_name,
                    enabled=en,
                    pool_class=pool_class,
                    target_host=target_host,
                    target_port=sport,
                    target_mode=target_mode,
                    preserve_endpoint_port=endpoint_port,
                    public_hostname=(desired_hostname or "") if public_hostname is not None else None,
                    runtime_verified=False,
                    **({"managed_request": managed_request} if managed_request is not None else {}),
                )
                endpoint_host = remote.get("endpoint_host") or endpoint_host
                if "public_hostname" in remote:
                    from frp_hostname import preserve_stored_public_hostname
                    desired_hostname = preserve_stored_public_hostname(remote.get("public_hostname"))
                endpoint_port = remote.get("endpoint_port")
                pending = int(remote.get("pending_allocation") or 0)
                if en:
                    status = remote.get("status") or "DEGRADED"
                    reason = remote.get("reason") or "Runtime activation pending."
                    if pending:
                        status = "DEGRADED"
                        reason = reason or "Endpoint allocation is pending on the Server."
                else:
                    status = "DISABLED"
                    reason = DISABLED_OPERATOR_REASON
            except mgmt.MgmtAmbiguousWriteError as exc:
                report = reconcile_agent_mgmt_side_effects(plane_db, root=root)
                if report.get("ok"):
                    raise ControlPlaneError(
                        "ERROR:\nServer endpoint allocation response was lost.\n\n"
                        "Previous configuration was restored.\n\nOriginal error:\n%s" % exc
                    ) from exc
                details = "\n".join(
                    "  %s" % failure for failure in (report.get("failures") or [])
                ) or "  unknown"
                raise ControlPlaneError(
                    "ERROR:\nServer endpoint allocation response was lost.\n\n"
                    "PARTIAL: Server Remote Service state could not be fully restored.\n"
                    "RECOVERY_REQUIRED\n\nCompensation failures:\n%s\n\n"
                    "Original error:\n%s\n\nRun:\n  system diagnostics" % (details, exc)
                ) from exc
            except ControlPlaneError:
                effects = _agent_mgmt_effects(plane_db)
                if recorded_mgmt_effect is not None:
                    effects[:] = [
                        item for item in effects if item is not recorded_mgmt_effect
                    ]
                raise
            except (Exception, KeyboardInterrupt) as exc:
                # Treat an unexpected exception at the write boundary as
                # ambiguous too: test doubles and lower transports can fail
                # after the Server mutation but before the return reaches us.
                cause = str(exc) or "interrupted from the keyboard"
                report = reconcile_agent_mgmt_side_effects(plane_db, root=root)
                if report.get("ok"):
                    raise ControlPlaneError(
                        "ERROR:\nServer endpoint allocation response was lost.\n\n"
                        "Previous configuration was restored.\n\nOriginal error:\n%s" % cause
                    ) from exc
                details = "\n".join(
                    "  %s" % failure for failure in (report.get("failures") or [])
                ) or "  unknown"
                raise ControlPlaneError(
                    "ERROR:\nServer endpoint allocation response was lost.\n\n"
                    "PARTIAL: Server Remote Service state could not be fully restored.\n"
                    "RECOVERY_REQUIRED\n\nCompensation failures:\n%s\n\n"
                    "Original error:\n%s\n\nRun:\n  system diagnostics" % (details, cause)
                ) from exc
        else:
            client_sel = identity.get("machine_id") or identity.get("hostname") or host_name
            try:
                client = plane_db.get_client(client_sel)
            except Exception:
                client = None
            if client is None:
                # Create a local stand-in client row for tests / offline-first.
                try:
                    client = plane_db.require_client(client_sel)
                except ControlPlaneError:
                    # Register ephemeral client for this agent identity
                    def ensure_client():
                        cid = identity.get("machine_id") or _new_id("cli")
                        now = utc_now_iso()
                        plane_db.conn.execute(
                            "INSERT OR IGNORE INTO clients(id, label, hostname, status, trust_status, connected, "
                            "row_version, created_at, updated_at) VALUES (?, ?, ?, 'connected', 'trusted', 1, 1, ?, ?)",
                            (cid, host_name, host_name, now, now),
                        )
                        return {"entity": {"type": "client", "id": cid, "name": host_name}, "operation": "ensure"}

                    plane_db._mutate("ensure agent client", "ensure client", ensure_client)
                    client = plane_db.get_client(identity.get("machine_id") or host_name)
            if endpoint_port is None and en:
                try:
                    endpoint_port = allocate_endpoint_port(plane_db, client["id"], name, pool_class)
                except ControlPlaneError:
                    if existing is None:
                        # New service while pool exhausted at create time with server available → hard fail
                        raise
                    pending = 1
                    status = "DEGRADED"
                    reason = "No endpoint port is currently available"

    # Target reachability is independent of proxy registration, including a
    # this-host target behind a correctly registered local FRP proxy.
    if destination_identity_reason and en:
        status = "DEGRADED"
        reason = destination_identity_reason
    elif en and endpoint_port is not None and pending == 0:
        if not _probe_tcp(target_host, sport):
            destination_unreachable = True
            status = "DEGRADED"
            reason = DESTINATION_UNREACHABLE_REASON

    # An explicit synchronize of a service whose live proof still holds must not
    # rewrite its Agent row to DEGRADED/runtime_verified=0: the Server already
    # answered HEALTHY for the identical, unchanged publication, so the rewrite
    # only manufactures a transient false DEGRADED (mirrored to the Server).
    # Every other case keeps the fail-closed write below.
    keep_verified = bool(
        preserve_verified and reconcile_existing and live_mgmt and en
        and existing is not None
        and status == "HEALTHY" and not pending
        and not destination_unreachable and not destination_identity_reason
        and existing["status"] == "HEALTHY"
        and int(existing["runtime_verified"] or 0) == 1
        and not (existing["reason"] or "")
        and endpoint_port is not None
        and existing["endpoint_port"] == endpoint_port
    )
    if keep_verified:
        reason = ""

    now = utc_now_iso()
    client_for_pub = client

    class StaleReconciliation(ControlPlaneError):
        """Skip stale replay without recording a no-op revision."""

    def write_all():
        # _mutate holds BEGIN IMMEDIATE here on the autonomous path. The
        # earlier catalog guard cannot cover an edit committed before BEGIN.
        # Operator edits retain their existing semantics. Live reconciliation
        # also compares intent atomically below, after the Server upsert.
        if not server_reachable and reconciliation_intent_changed():
            raise StaleReconciliation("Remote Service changed during synchronization")
        # Nested helpers (set_published_service) also call _mutate; run them as batch
        # participants of this outer transaction.
        with plane_db.batch():
            create_new_objects(plane_db, new_objects)
            # An earlier release stored a second row for the same name in another letter case.
            plane_db.conn.execute("DELETE FROM agent_remote_services WHERE name = ? COLLATE NOCASE AND name <> ?", (name, name))
            if (
                server_reachable
                and not live_mgmt
                and client_for_pub is not None
                and endpoint_port is not None
                and pending == 0
            ):
                plane_db.set_published_service(
                    client_for_pub["id"],
                    name,
                    service_type="tcp",
                    target_mode=target_mode,
                    target_host=target_host,
                    target_port=sport,
                    enabled=en,
                    public_port=endpoint_port,
                    public_hostname=desired_hostname,
                )
                pub = plane_db.conn.execute(
                    "SELECT id FROM published_services WHERE client_id = ? AND name = ?",
                    (client_for_pub["id"], name),
                ).fetchone()
                sobj_row = get_service_object(plane_db, svc_name)
                plane_db.conn.execute(
                    "INSERT OR REPLACE INTO remote_service_meta"
                    "(service_id, status, pool_class, service_object_id, destination_name, "
                    "destination_client_id, pending_allocation, delete_pending, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
                    (
                        pub["id"],
                        status if en else "DISABLED",
                        pool_class,
                        sobj_row["id"] if sobj_row else None,
                        dest_token,
                        destination_client_id,
                        pending,
                        reason,
                    ),
                )
            if reconcile_existing and (not server_reachable or live_mgmt):
                expected = {field: _row_get(existing, field) for field in intent_fields}
                if keep_verified:
                    expected.update({"status": "HEALTHY", "runtime_verified": 1})
                changed = _transition_agent_remote_service(
                    plane_db, name, status if en else "DISABLED", reason,
                    expected=expected,
                    updates={
                        "destination": dest_token,
                        "destination_client_id": destination_client_id,
                        "service_object": svc_name,
                        "enabled": 1 if en else 0,
                        "endpoint_host": endpoint_host,
                        "endpoint_port": endpoint_port,
                        "public_hostname": desired_hostname,
                        "pending_allocation": pending,
                        "delete_pending": 0,
                        "pool_class": pool_class,
                        "updated_at": now,
                        "runtime_verified": 1 if keep_verified else 0,
                        "enrollment_seed": 0,
                    },
                )
                if not changed:
                    raise StaleReconciliation("Remote Service changed during synchronization")
            else:
                plane_db.conn.execute(
                    "INSERT OR REPLACE INTO agent_remote_services"
                    "(name, destination, destination_client_id, service_object, enabled, status, "
                    "endpoint_host, endpoint_port, pending_allocation, delete_pending, pool_class, "
                    "public_hostname, reason, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
                    (
                        name,
                        dest_token,
                        destination_client_id,
                        svc_name,
                        1 if en else 0,
                        status if en else "DISABLED",
                        endpoint_host,
                        endpoint_port,
                        pending,
                        pool_class,
                        desired_hostname,
                        reason,
                        now,
                    ),
                )
            return {"entity": {"type": "remote-service", "id": name, "name": name}, "operation": "set"}

    try:
        result = plane_db._mutate("set remote-service %s" % name, "set remote service", write_all)
    except StaleReconciliation:
        if recorded_mgmt_effect is not None:
            # Never compensate stale replay back over a newer operator action.
            # Keep earlier batch effects; synchronize retries with fresh intent.
            effects = _agent_mgmt_effects(plane_db)
            effects[:] = [item for item in effects if item is not recorded_mgmt_effect]
            current = plane_db.conn.execute(
                "SELECT delete_pending FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)
            ).fetchone()
            if current is None or current["delete_pending"]:
                receipt = remote.get("publication")
                if not receipt:
                    raise ControlPlaneError("Stale publication cleanup lacks a Server receipt; recovery required")
                try:
                    cleaned = mgmt.delete_remote_service_on_server(
                        root=root, name=name, expected_publication=receipt,
                    )
                    if cleaned.get("status") not in ("DELETED", "ABSENT", "SUPERSEDED"):
                        raise RuntimeError("cleanup was not confirmed")
                except Exception as exc:
                    raise ControlPlaneError("Stale publication cleanup was not confirmed; recovery required") from exc
        return {"operation": "skipped", "skipped": True,
                "reason": "Remote Service changed during synchronization"}
    except (Exception, KeyboardInterrupt) as exc:
        # Server mutation already happened on the live path; compensate before re-raising.
        if live_mgmt and getattr(plane_db, "_agent_mgmt_side_effects", None):
            msg = str(exc)
            if "Previous configuration was restored" in msg or "rollback was not fully successful" in msg:
                raise_agent_mgmt_activation_failure(
                    plane_db,
                    root=root,
                    cause=exc,
                    local_restored="Previous configuration was restored" in msg,
                )
            report = reconcile_agent_mgmt_side_effects(plane_db, root=root)
            if not report.get("ok"):
                details = "\n".join("  %s" % f for f in (report.get("failures") or [])) or "  unknown"
                raise ControlPlaneError(
                    "ERROR:\nRemote Service change failed after Server mutation.\n\n"
                    "PARTIAL: Server Remote Service state could not be fully restored.\n"
                    "RECOVERY_REQUIRED\n\n"
                    "Compensation failures:\n%s\n\n"
                    "Original error:\n%s\n\n"
                    "Run:\n  system diagnostics" % (details, msg)
                ) from exc
        raise

    def _persist_status(next_status: str, next_reason: str) -> bool:
        verified = 1 if str(next_status or "").upper() == "HEALTHY" else 0
        guard = ''
        guard_params = ()
        if verified:
            import drlink_v24_runtime as runtime

            if not runtime._isolated_skip_fixture(root or getattr(plane_db, 'root', None)):
                # apply invalidates verification BEFORE replacing a generation.
                # Do not replay an earlier successful read over that invalidation.
                guard = (" AND runtime_verified = 1 AND status = 'HEALTHY'"
                         " AND enabled = 1 AND delete_pending = 0"
                         " AND endpoint_port = ? AND service_object = ? COLLATE NOCASE")
                guard_params = (endpoint_port, svc_name)
        expected = {}
        if verified and guard_params:
            expected = {"runtime_verified": 1, "status": "HEALTHY", "enabled": 1,
                        "delete_pending": 0, "endpoint_port": endpoint_port,
                        "service_object": svc_name}
        return _transition_agent_remote_service(
            plane_db, name, next_status, next_reason,
            updates={"runtime_verified": verified, "updated_at": utc_now_iso()},
            expected=expected)

    # Nested Bundle Apply writes desired state only; the outer plan activates runtime.
    if in_batch:
        result["view"] = {
            "name": name,
            "destination": dest_token,
            "relay_host": host_name if relay else "-",
            "service": svc_name,
            "enabled": en,
            "status": status if en else "DISABLED",
            "endpoint": (
                "Pending allocation"
                if pending or endpoint_port is None
                else "%s:%s" % (endpoint_host, endpoint_port)
            ),
            "endpoint_host": endpoint_host,
            "endpoint_port": endpoint_port,
            "reason": reason,
            "connection": None,
        }
        return result

    # Runtime activation: desired DB alone must never imply HEALTHY. A
    # deliberate Agent pause is an independent lifecycle intent; configuration
    # edits may update desired state and Server reservations but must not start
    # the runtime behind that pause.
    runtime_ok = False
    runtime_error = ""
    runtime_attempted = False
    from drlink_agent_lifecycle import load_lifecycle_intent
    lifecycle_paused = load_lifecycle_intent(root) != "running"
    if en and lifecycle_paused and not destination_identity_reason:
        status = "DEGRADED"
        if not pending and endpoint_port is not None:
            reason = "Agent runtime is intentionally paused."
        else:
            reason = reason or "Agent runtime is intentionally paused."
        _persist_status(status, reason)
        if live_mgmt:
            _push_agent_remote_service_status(plane_db, root=root, names=[name])
        _clear_agent_mgmt_side_effects(plane_db)
    elif (
        en
        and endpoint_port is not None
        and pending == 0
        and server_reachable
        and not destination_identity_reason
    ):
        runtime_attempted = True
        try:
            import drlink_v24_runtime as runtime

            applied = runtime.apply_agent_runtime(plane_db, root=root)
            if applied.get("skipped"):
                # Unit-test shortcut: treat allocation success as verified.
                runtime_ok = True
            elif applied.get("ok"):
                runtime_ok = True
            else:
                runtime_error = applied.get("error") or "Runtime activation failed"
        except (Exception, KeyboardInterrupt) as exc:
            runtime_error = str(exc) or "interrupted"
        service_status, service_reason = (
            runtime.verified_remote_service_status(plane_db, name, root=root)
            if runtime_ok else ('DEGRADED', runtime_error)
        )
        if runtime_ok and destination_unreachable:
            status = "DEGRADED"
            reason = DESTINATION_UNREACHABLE_REASON
            _persist_status(status, reason)
            if live_mgmt:
                _push_agent_remote_service_status(plane_db, root=root, names=[name])
            _clear_agent_mgmt_side_effects(plane_db)
        elif runtime_ok and service_status != 'HEALTHY':
            # Other proxies may have activated successfully while this one was
            # omitted or superseded. Preserve intent/endpoint and retry later;
            # never acknowledge aggregate success as this service's HEALTHY.
            status, reason = service_status, service_reason
            _persist_status(status, reason)
            if live_mgmt:
                _push_agent_remote_service_status(plane_db, root=root, names=[name])
            _clear_agent_mgmt_side_effects(plane_db)
        elif runtime_ok:
            status = "HEALTHY"
            reason = ""
            if live_mgmt:
                try:
                    import drlink_mgmt_sync as mgmt

                    ack = mgmt.upsert_remote_service_on_server(
                        root=root,
                        name=name,
                        destination=dest_token,
                        destination_client_id=destination_client_id,
                        service=svc_name,
                        enabled=en,
                        pool_class=pool_class,
                        target_host=target_host_for_runtime,
                        target_port=sport_for_runtime,
                        target_mode=target_mode,
                        preserve_endpoint_port=endpoint_port,
                        runtime_verified=True,
                        **({"managed_request": managed_request} if managed_request is not None else {}),
                    )
                    # Server HEALTHY must not overwrite a local unreachable probe.
                    ack_status = str(ack.get("status") or status).upper()
                    ack_reason = str(ack.get("reason") or "")
                    if ack_status == "DEGRADED":
                        status = "DEGRADED"
                        reason = ack_reason or "Runtime activation pending."
                    else:
                        # The management round trip is another runtime race
                        # boundary. Recheck before publishing the final result.
                        status, reason = runtime.verified_remote_service_status(
                            plane_db, name, root=root
                        )
                except Exception as exc:
                    status = "DEGRADED"
                    reason = "Runtime applied locally but Server acknowledgement failed: %s" % exc
                    runtime_ok = False
            if not _persist_status(status, reason):
                status = 'DEGRADED'
                current = plane_db.conn.execute(
                    "SELECT reason FROM agent_remote_services WHERE name = ?", (name,)
                ).fetchone()
                reason = (str(current['reason'] or '') if current else '') or 'Runtime generation changed during activation.'
            if live_mgmt:
                if status == "HEALTHY":
                    try:
                        # The runtime-verified upsert above can race a lifecycle
                        # projection that started before this direct operator edit.
                        # Persist local HEALTHY first, then make one final
                        # idempotent Server projection while the shared
                        # synchronize lock is still held.
                        _push_agent_remote_service_status(
                            plane_db, root=root, names=[name], require_ack=True
                        )
                        confirmed = plane_db.conn.execute(
                            "SELECT status, reason, runtime_verified FROM agent_remote_services "
                            "WHERE name = ? COLLATE NOCASE",
                            (name,),
                        ).fetchone()
                        if (confirmed is None
                                or str(confirmed["status"] or "").upper() != "HEALTHY"
                                or int(confirmed["runtime_verified"] or 0) != 1):
                            status = "DEGRADED"
                            reason = (
                                str(confirmed["reason"] or "") if confirmed is not None else ""
                            ) or "Server did not confirm the final runtime status."
                            runtime_ok = False
                    except Exception as exc:
                        status = "DEGRADED"
                        reason = (
                            "Runtime applied locally but Server acknowledgement failed: %s" % exc
                        )
                        runtime_ok = False
                        _persist_status(status, reason)
                        # Best effort: if a previous HEALTHY write committed before
                        # its response was lost, immediately project the local
                        # fail-closed state back to Server too.
                        _push_agent_remote_service_status(
                            plane_db, root=root, names=[name]
                        )
                else:
                    _push_agent_remote_service_status(plane_db, root=root, names=[name])
            # Local desired state is the new definition; do not compensate Server.
            _clear_agent_mgmt_side_effects(plane_db)
        else:
            status = "DEGRADED"
            reason = runtime_error or "Runtime activation pending."
            _persist_status(status, reason)
            # New service whose runtime failed: release Server reservation when safe.
            if existing is None and live_mgmt:
                report = reconcile_agent_mgmt_side_effects(plane_db, root=root)
                if report.get("ok"):
                    changed = _transition_agent_remote_service(
                        plane_db, name, "DEGRADED", reason,
                        updates={"endpoint_port": None, "pending_allocation": 1,
                                 "runtime_verified": 0, "updated_at": utc_now_iso()},
                    )
                    if not changed:
                        raise StaleReconciliation("New Remote Service disappeared during compensation")
                    endpoint_port = None
                    pending = 1
                else:
                    details = (
                        "\n".join("  %s" % f for f in (report.get("failures") or []))
                        or "  unknown"
                    )
                    raise ControlPlaneError(
                        "ERROR:\nRuntime activation failed.\n\n"
                        "PARTIAL: Server Remote Service state could not be fully restored.\n"
                        "RECOVERY_REQUIRED\n\n"
                        "Compensation failures:\n%s\n\n"
                        "Run:\n  system diagnostics" % details
                    )
            elif live_mgmt:
                # UPDATE kept local+Server on the new definition (DEGRADED), not rolled back.
                _push_agent_remote_service_status(plane_db, root=root, names=[name])
                _clear_agent_mgmt_side_effects(plane_db)
            else:
                _clear_agent_mgmt_side_effects(plane_db)
    elif destination_identity_reason and en:
        _persist_status(status, reason or destination_identity_reason)
        if live_mgmt:
            _push_agent_remote_service_status(plane_db, root=root, names=[name])
        _clear_agent_mgmt_side_effects(plane_db)
    elif not en and lifecycle_paused:
        # Pause already keeps the runtime stopped. Updating a disabled desired
        # service while paused must not restart an empty runtime generation.
        status = "DISABLED"
        reason = DISABLED_OPERATOR_REASON
        _persist_status(status, reason)
        if live_mgmt:
            _push_agent_remote_service_status(plane_db, root=root, names=[name])
        _clear_agent_mgmt_side_effects(plane_db)
    elif not en:
        # Disabled desired state is not proof the old frpc listener stopped.
        try:
            import drlink_v24_runtime as runtime

            applied = runtime.apply_agent_runtime(plane_db, root=root)
            if not isinstance(applied, dict) or not applied.get("ok"):
                raise RuntimeError("runtime refresh did not confirm success")
        except Exception as exc:
            status = "DEGRADED"
            reason = "Runtime deactivation could not be verified."
            _persist_status(status, reason)
            # Server desired-state disable remains intact; never roll back to
            # ENABLED simply because the local runtime refresh failed.
            _clear_agent_mgmt_side_effects(plane_db)
            raise ControlPlaneError(
                "ERROR:\nRemote Service was marked disabled, but runtime "
                "deactivation could not be verified.\n\n"
                "PARTIAL: The previous relay endpoint may remain active until "
                "the Agent runtime is refreshed.\n"
                "Run:\n  system diagnostics\n  system restart\n"
                "Then verify the service is disabled and its endpoint is closed."
            ) from exc
        status = "DISABLED"
        reason = DISABLED_OPERATOR_REASON
        _persist_status(status, reason)
        if live_mgmt:
            _push_agent_remote_service_status(plane_db, root=root, names=[name])
        _clear_agent_mgmt_side_effects(plane_db)
    else:
        _clear_agent_mgmt_side_effects(plane_db)

    # S-009: an online activation attempt can save desired state but fail to
    # activate the actual runtime. This is not a successful enable operation.
    # The flag is explicit so offline/unallocated/paused saved intent still
    # returns success while CLI callers fail nonzero on an attempted activation
    # that never reached independently verified HEALTHY.
    result["activation_failed"] = bool(runtime_attempted and status != "HEALTHY")
    result["view"] = {
        "name": name,
        "destination": dest_token,
        "relay_host": host_name if relay else "-",
        "service": svc_name,
        "public_hostname": desired_hostname,
        "enabled": en,
        "status": status if en else "DISABLED",
        "endpoint": (
            "Pending allocation"
            if pending or endpoint_port is None
            else "%s:%s" % (endpoint_host, endpoint_port)
        ),
        "endpoint_host": endpoint_host,
        "endpoint_port": endpoint_port,
        "reason": reason,
        "connection": (
            None
            if pending or endpoint_port is None or status != "HEALTHY"
            else "ssh -p %s <username>@%s" % (endpoint_port, endpoint_host)
            if sport == 22
            else "%s:%s" % (endpoint_host, endpoint_port)
        ),
    }
    return result


def _probe_tcp(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def agent_service_definition(plane_db, name: str) -> Optional[dict]:
    """What a Review or question shows of a Remote Service of this Agent; None when there is none."""
    row = plane_db.conn.execute(
        "SELECT destination, destination_client_id, service_object, enabled, public_hostname, delete_pending "
        "FROM agent_remote_services WHERE name = ? COLLATE NOCASE ORDER BY rowid", (name,)).fetchone()
    return None if row is None else dict(row)


def _refuse_other_definition(plane_db, name: str, expected) -> None:
    if expected is not _UNREVIEWED_REMOTE_SERVICE and agent_service_definition(plane_db, name) != expected:
        from drlink_control_plane import CHANGED_SINCE_REVIEW, ConcurrencyError
        raise ConcurrencyError(CHANGED_SINCE_REVIEW)


def unset_remote_service_agent(plane_db, name: str, *, root: Optional[str] = None, server_reachable: bool = True,
                               managed_request: Optional[dict] = None, expected_definition=_UNREVIEWED_REMOTE_SERVICE) -> dict:
    name = validate_public_name(name, "Remote Service name")
    if not getattr(plane_db, "_batch_mode", False) and not _agent_synchronize_lock_held():
        import drlink_v24_runtime as runtime
        from frp_control_locks import ExclusiveFileLock, LockTimeout
        actual_root = root if root is not None else getattr(plane_db, "root", None)
        try:
            with ExclusiveFileLock(runtime._client_state_path(actual_root).with_name("client-synchronize.lock"),
                                   timeout=float(os.environ.get("DRLINK_SYNCHRONIZE_LOCK_TIMEOUT") or 180)):
                depth = _agent_synchronize_lock_enter()
                try:
                    return unset_remote_service_agent(plane_db, name, root=root, server_reachable=server_reachable, managed_request=managed_request,
                                                      expected_definition=expected_definition)
                finally:
                    _agent_synchronize_lock_restore(depth)
        except LockTimeout as exc:
            raise ControlPlaneError("Another Agent synchronization is in progress. Retry after it finishes.") from exc
    _refuse_other_definition(plane_db, name, expected_definition)
    if pending_web_agent_record(plane_db,name):
        raise ControlPlaneError("Pending FQDN must use the online web publication workflow")
    existing = plane_db.conn.execute(
        "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    if not existing:
        raise ControlPlaneError(cli_error("Remote Service '%s' was not found." % name))
    identity = load_agent_identity(root)
    host_name = identity.get("hostname") or identity.get("label") or "this-host"

    import drlink_mgmt_sync as mgmt

    live_mgmt = bool(server_reachable and mgmt.use_live_mgmt_path(root))
    if live_mgmt:
        try:
            # Establish backend availability before attempting a remote delete.
            # A failed POST is never reclassified as safe offline intent.
            mgmt.fetch_server_catalog(root)
        except mgmt.MgmtUnavailableError:
            server_reachable = False
            live_mgmt = False
    if managed_request is not None and not live_mgmt:
        raise ControlPlaneError("Managed request requires current Server confirmation. No changes were applied.")
    if live_mgmt:
        prev_mgmt = _agent_remote_service_mgmt_snapshot(
            plane_db, existing, root=root, host_name=host_name
        )
        try:
            mgmt.delete_remote_service_on_server(root=root, name=name,
                **({"managed_request": managed_request} if managed_request is not None else {}))
        except mgmt.MgmtAmbiguousWriteError as exc:
            if getattr(plane_db, "_batch_mode", False):
                if not existing["delete_pending"]:
                    # A Bundle takes everything back: this one may be gone on the Server.
                    _record_agent_mgmt_effect(plane_db, dict(prev_mgmt, op="delete-rs"))
                raise
            # The Server may have deleted it. Publishing it again is not what was asked: keep the intent.
            unset_remote_service_agent(plane_db, name, root=root, server_reachable=False)
            raise ControlPlaneError(
                "ERROR:\nThe Server did not confirm the deletion of Remote Service '%s'.\n\n"
                "It is closed on this Agent and marked for deletion. The Agent deletes it on the Server "
                "when it synchronizes next.\n\nRun:\n  system synchronize" % name) from exc
        except ControlPlaneError:
            raise
        except Exception as exc:
            raise ControlPlaneError(
                "ERROR:\nServer Remote Service delete failed.\n\n%s\n\nNo changes were applied." % exc
            ) from exc
        effect = dict(prev_mgmt)
        effect["op"] = "delete-rs"
        _record_agent_mgmt_effect(plane_db, effect)

    def write():
        plane_db.conn.execute("DELETE FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,))
        if server_reachable and not live_mgmt:
            client = None
            if identity.get("machine_id"):
                client = plane_db.get_client(identity["machine_id"])
            if client is None and identity.get("hostname"):
                client = plane_db.get_client(identity["hostname"])
            if client is not None:
                pub = plane_db.conn.execute(
                    "SELECT * FROM published_services WHERE client_id = ? AND name = ?",
                    (client["id"], name),
                ).fetchone()
                if pub:
                    if pub["public_port"] is not None:
                        plane_db.conn.execute(
                            "UPDATE port_reservations SET released = 1 WHERE public_port = ?",
                            (pub["public_port"],),
                        )
                    plane_db.conn.execute("DELETE FROM remote_service_meta WHERE service_id = ?", (pub["id"],))
                    plane_db.conn.execute("DELETE FROM published_services WHERE id = ?", (pub["id"],))
        elif not server_reachable:
            # Queue deletion intent: keep a tombstone marker via insert with delete_pending
            plane_db.conn.execute(
                "INSERT OR REPLACE INTO agent_remote_services"
                "(name, destination, destination_client_id, service_object, enabled, status, "
                "endpoint_host, endpoint_port, pending_allocation, delete_pending, pool_class, "
                "reason, updated_at) "
                "VALUES (?, ?, ?, ?, 0, 'DISABLED', ?, ?, 0, 1, ?, 'delete pending sync', ?)",
                (
                    name,
                    existing["destination"],
                    _row_get(existing, "destination_client_id"),
                    existing["service_object"],
                    existing["endpoint_host"],
                    existing["endpoint_port"],
                    existing["pool_class"],
                    utc_now_iso(),
                ),
            )
        return {"entity": {"type": "remote-service", "id": name, "name": name}, "operation": "delete"}

    try:
        result = plane_db._mutate("unset remote-service %s" % name, "delete remote service", write)
    except (Exception, KeyboardInterrupt) as exc:
        if live_mgmt and getattr(plane_db, "_agent_mgmt_side_effects", None):
            msg = str(exc)
            if "Previous configuration was restored" in msg or "rollback was not fully successful" in msg:
                raise_agent_mgmt_activation_failure(
                    plane_db,
                    root=root,
                    cause=exc,
                    local_restored="Previous configuration was restored" in msg,
                )
            report = reconcile_agent_mgmt_side_effects(plane_db, root=root)
            if not report.get("ok"):
                details = "\n".join("  %s" % f for f in (report.get("failures") or [])) or "  unknown"
                raise ControlPlaneError(
                    "ERROR:\nRemote Service delete failed after Server mutation.\n\n"
                    "PARTIAL: Server Remote Service state could not be fully restored.\n"
                    "RECOVERY_REQUIRED\n\n"
                    "Compensation failures:\n%s\n\n"
                    "Original error:\n%s\n\n"
                    "Run:\n  system diagnostics" % (details, msg)
                ) from exc
        raise
    # Nested synchronize / Bundle Apply defers runtime to one final apply.
    if getattr(plane_db, "_batch_mode", False):
        return result
    # Always remove local runtime proxy immediately (including offline tombstone deletes).
    # The desired-state deletion may already be committed locally and on the
    # Server. An unsuccessful frpc refresh must not be reported as a completed
    # removal while the prior runtime could still expose the endpoint.
    try:
        import drlink_v24_runtime as runtime

        applied = runtime.apply_agent_runtime(plane_db, root=root)
        if not isinstance(applied, dict) or not applied.get("ok"):
            raise RuntimeError("runtime refresh did not confirm success")
    except (Exception, KeyboardInterrupt) as exc:
        _clear_agent_mgmt_side_effects(plane_db)
        raise ControlPlaneError(
            "ERROR:\nRemote Service deletion was saved, but runtime deactivation "
            "could not be verified.\n\n"
            "PARTIAL: The previous relay endpoint may remain active until "
            "the Agent runtime is refreshed.\n"
            "Run:\n  system diagnostics\n  system restart\n"
            "Then verify the service is absent and its endpoint is closed."
        ) from exc
    _clear_agent_mgmt_side_effects(plane_db)
    return result


def format_remote_service_view(view: dict) -> str:
    status = str(view.get("status") or "")
    if status == "HEALTHY":
        headline = "Remote Service activated."
    elif status == "DISABLED":
        headline = "Remote Service configuration saved."
    else:
        headline = "Remote Service configuration saved.\nRuntime activation pending."
    lines = [
        headline,
        "",
        "Name        : %s" % view["name"],
        "Destination : %s" % view["destination"],
    ]
    if view.get("relay_host") and view["relay_host"] != "-":
        lines.append("Relay Host  : %s" % view["relay_host"])
    lines.extend(
        [
            "Service     : %s" % view["service"],
            "Hostname    : %s" % (view.get("public_hostname") or "-"),
            "Status      : %s" % view["status"],
            "Endpoint    : %s" % view["endpoint"],
        ]
    )
    if view.get("reason"):
        lines.extend(["", "Reason:", "  %s" % view["reason"]])
    if view.get("connection") and view["status"] == "HEALTHY":
        lines.extend(["", "Connection:", "  %s" % view["connection"]])
    if view.get("status") == "DEGRADED":
        reason_l = (view.get("reason") or "").lower()
        if "unreachable" in reason_l:
            follow = "The service will become available automatically when connectivity is restored."
        elif "runtime" in reason_l:
            follow = "Runtime activation will complete after a successful Agent/frpc apply."
        else:
            follow = "Endpoint allocation and activation will complete automatically after reconnect."
        lines.extend(["", "Configuration was saved.", follow])
    return "\n".join(lines) + "\n"


def probe_agent_runtime_unit(*, root: Optional[str] = None) -> dict:
    """Read-only probe of the Agent frpc unit (drlink-client / launchd).

    Returns {level, detail} where level is Healthy|Paused|Critical|Warning|Unknown.
    Does not start/stop services. Test roots may inject DRLINK_TEST_RUNTIME_UNIT.
    """
    try:
        from drlink_agent_lifecycle import load_lifecycle_intent
        lifecycle_intent = load_lifecycle_intent(root)
    except Exception:
        lifecycle_intent = "running"
    if lifecycle_intent == "unknown":
        return {"level": "Critical", "detail": "the record of a pause cannot be read; "
                "write it anew with system resume or system pause"}
    paused = lifecycle_intent == "paused"

    def inactive_status():
        if paused:
            return {"level": "Paused", "detail": "Agent runtime is intentionally paused"}
        try:
            from frp_doctor import Paths, agent_runtime_required
            required = agent_runtime_required(
                Paths(root), _load_enrolled_client_state(root, None)
            )
        except Exception:
            required = True
        if not required:
            return {
                "level": "Healthy",
                "detail": "Agent runtime is inactive as expected; no enabled relay services",
                "runtime_required": False,
            }
        return {"level": "Critical", "detail": "drlink-client.service is inactive"}

    inject = str(os.environ.get("DRLINK_TEST_RUNTIME_UNIT") or "").strip()
    if inject:
        # Formats: "failed:start-limit-hit" | "active" | "inactive" | "unknown:reason"
        parts = inject.split(":", 1)
        state = parts[0].strip().lower()
        detail = parts[1].strip() if len(parts) > 1 else ""
        if state in ("failed", "critical"):
            msg = "drlink-client.service is failed"
            if detail:
                msg = "%s (Result=%s)" % (msg, detail)
            return {"level": "Critical", "detail": msg}
        if state in ("active", "healthy", "running"):
            if paused:
                return {"level": "Warning", "detail": "runtime is active while lifecycle intent is paused"}
            return {"level": "Healthy", "detail": "drlink-client.service is active"}
        if state in ("inactive", "dead"):
            return inactive_status()
        return {"level": "Unknown", "detail": detail or inject}

    root_s = str(root or "").rstrip("/")
    if root_s not in ("", "/") or str(os.environ.get("FRP_SKIP_SYSTEMD") or "").strip() == "1":
        return {
            "level": "Unknown",
            "detail": "Runtime unit status unavailable in this environment",
        }

    import subprocess

    try:
        proc = subprocess.run(
            ["systemctl", "show", "drlink-client", "-p", "ActiveState", "-p", "Result", "-p", "SubState"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        # macOS / systems without systemctl
        try:
            proc = subprocess.run(
                ["launchctl", "print", "system/com.datarelay.drlink.frpc"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            text = (proc.stdout or "") + (proc.stderr or "")
            if proc.returncode != 0:
                if paused:
                    return {"level": "Paused", "detail": "Agent runtime is intentionally paused"}
                return {
                    "level": "Critical",
                    "detail": "macOS Agent runtime job is not loaded",
                }
            # "runs" counts the starts, so a job that ended has it too.
            if re.search(r"^\s*state\s*=\s*running\s*$", text, re.M | re.I):
                if paused:
                    return {"level": "Warning", "detail": "runtime is active while lifecycle intent is paused"}
                return {"level": "Healthy", "detail": "macOS Agent runtime is running"}
            return {"level": "Warning", "detail": "macOS Agent runtime is loaded but not running"}
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return {
                "level": "Unknown",
                "detail": "Runtime unit status unavailable on this platform",
            }

    props = {}
    for line in (proc.stdout or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    active = str(props.get("ActiveState") or "").lower()
    result = str(props.get("Result") or "").strip()
    if active == "failed" or result not in ("", "success"):
        msg = "drlink-client.service is failed"
        if result and result != "success":
            msg = "%s (Result=%s)" % (msg, result)
        return {"level": "Critical", "detail": msg}
    if active == "active":
        if paused:
            return {"level": "Warning", "detail": "runtime is active while lifecycle intent is paused"}
        return {"level": "Healthy", "detail": "drlink-client.service is active"}
    if active in ("inactive", "dead"):
        return inactive_status()
    if active:
        return {"level": "Warning", "detail": "drlink-client.service is %s" % active}
    return {"level": "Unknown", "detail": "drlink-client.service status could not be read"}


def inventory_remote_service_status(
    plane_db,
    client,
    *,
    enabled: bool,
    stored_status: str,
    runtime_verified: bool = False,
) -> str:
    """Operator-facing Remote Service status.

    Explicit disable and an offline Managed Host override a stored HEALTHY
    value. HEALTHY requires current runtime verification evidence — stored
    HEALTHY plus Managed Host connected alone must not display HEALTHY.
    """
    if not enabled:
        return "DISABLED"
    try:
        connectivity = plane_db.managed_host_connectivity(client)
    except Exception:
        connectivity = "disconnected"
    if connectivity != "connected":
        return "DEGRADED"
    stored = str(stored_status or "").strip().upper()
    if stored == "HEALTHY" and runtime_verified:
        return "HEALTHY"
    if stored == "DISABLED":
        return "DISABLED"
    return "DEGRADED"

def _load_enrolled_client_state(root: Optional[str], state: Optional[dict]) -> Optional[dict]:
    if isinstance(state, dict):
        return state
    for path in _agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", root
    ):
        if not path.is_file():
            continue
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(loaded, dict):
            return loaded
    return None


def _bootstrap_seed_names(root: Optional[str], state: Optional[dict] = None) -> set:
    """Return enrolled service ids that are seeds, not v2.4 runtime projections."""
    data = _load_enrolled_client_state(root, state)
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return set()
    names = set()
    for sid, rec in services.items():
        if not isinstance(rec, dict) or rec.get("v24_remote_service"):
            continue
        sid_s = str(rec.get("id") or sid).strip()
        if not sid_s or sid_s.lower().startswith("rs-"):
            continue
        try:
            names.add(validate_public_name(sid_s.lower(), "Remote Service name").lower())
        except ControlPlaneError:
            continue
    return names


def enrolled_target_object_name(target_host: str) -> Optional[str]:
    """Use the shared canonical name, including the existing 24-hex suffix.

    Server enrollment and Agent recovery must never choose independently
    truncated target names for the same signed destination.
    """
    return enrolled_destination_reference(target_host)[1]



def ensure_enrolled_service_object(plane_db, preset: str, port: int) -> dict:
    """Project a non-default enrolled target into canonical Service Objects.

    A preset is a template, not permission to reset an enrolled target port.
    Generated objects never overwrite an operator definition or bypass Server
    Service Object validation during subsequent Remote Service changes.
    """
    port = int(port)
    if port < 1 or port > 65535:
        raise ControlPlaneError('Enrolled service target port must be between 1 and 65535')
    existing = get_service_object(plane_db, preset)
    if existing and existing['type'] == 'tcp' and int(existing['port']) == port:
        return dict(existing)
    name = validate_public_name('enrolled-%s-%s' % (preset, port), 'Service Object name')
    existing = get_service_object(plane_db, name)
    if existing:
        if existing['type'] != 'tcp' or int(existing['port']) != port:
            raise ControlPlaneError('Enrolled Service Object %s conflicts with an existing definition. No definition was overwritten.' % name)
        return dict(existing)
    assert_service_public_name_available(plane_db, name, creating='object')
    now = utc_now_iso()
    # Only the explicit enrollment preset classifies a newly generated
    # object. Never infer an application from a TCP port or rewrite a
    # pre-existing operator/legacy object. The allocated Port is unchanged.
    application = preset if preset in ("http","https") else "tcp"
    with plane_db.batch():
        plane_db.conn.execute(
            "INSERT INTO service_objects(id, name, type, port, application, description, row_version, created_at, updated_at) "
            "VALUES (?, ?, 'tcp', ?, ?, 'Enrolled target', 1, ?, ?)",
            (_new_id('sobj'), name, port, application, now, now))
    return dict(get_service_object(plane_db, name))


def enrolled_destination_reference(target: str) -> tuple[str, Optional[str]]:
    """Compute the validated bootstrap reference without creating any state."""
    import hashlib
    from drlink_control_plane import normalize_object_value

    target = str(target or '127.0.0.1').strip()
    if target.lower() in ('127.0.0.1', 'localhost'):
        return '127.0.0.1', None
    try:
        target = str(ipaddress.ip_address(target))
    except ValueError:
        target = normalize_object_value('fqdn', target)
    name = 'enrolled-target-' + hashlib.sha256(target.encode()).hexdigest()[:24]
    return target, name


def ensure_enrolled_destination_object(plane_db, target: str) -> tuple[str, Optional[str]]:
    """Keep an explicit bootstrap target as a canonical destination reference.

    Self aliases use the existing self contract. Other targets get a stable,
    validated Network Object on both sides; a name collision cannot rewrite
    an operator definition. This does not verify connectivity or grant access.
    """
    target, name = enrolled_destination_reference(target)
    if name is None:
        return target, None
    try:
        ipaddress.ip_address(target)
        kind = 'ip'
    except ValueError:
        kind = 'fqdn'
    def validate_existing(row):
        if (row['origin'] == 'managed' or row['type'] != NETWORK_STORE[kind]
                or plane_db._object_values(row['id']) != [target]):
            raise ControlPlaneError(
                'Enrolled Network Object %s conflicts with an existing definition. '
                'No definition was overwritten.' % name)

    existing = plane_db.get_object(name)
    if existing is not None:
        validate_existing(existing)
        return target, name

    def create_only():
        # The public set operation also edits existing objects. Enrollment must
        # never overwrite a concurrent operator definition or reject an equal
        # target created by another simultaneously enrolling Agent.
        current = plane_db.get_object(name)
        if current is not None:
            validate_existing(current)
            return {'operation': 'noop', 'after': target}
        assert_network_public_name_available(plane_db, name, creating='object')
        oid, now = _new_id('obj'), utc_now_iso()
        plane_db.conn.execute(
            "INSERT INTO objects(id, name, type, origin, description, status, row_version, "
            "created_at, updated_at) VALUES (?, ?, ?, 'static', 'Enrolled target', 'active', 1, ?, ?)",
            (oid, name, NETWORK_STORE[kind], now, now))
        plane_db.conn.execute(
            'INSERT INTO object_values(object_id, value, normalized) VALUES (?, ?, ?)',
            (oid, target, target))
        return {'operation': 'create', 'entity': {'type': 'object', 'id': oid, 'name': name}, 'after': target}

    plane_db._mutate('set network-object ' + name, 'project enrolled destination', create_only)
    return target, name


def project_enrolled_services_into_agent_catalog(
    plane_db,
    *,
    root: Optional[str] = None,
    state: Optional[dict] = None,
) -> list:
    """Seed missing bootstrap services into the Agent catalog.

    Enrollment ``client-state`` is migration input only. An existing
    ``agent_remote_services`` row is authoritative operator state and is
    left unchanged, including enablement, destination, service, and
    public port. Only an unedited enrollment seed with the known erroneous
    self binding may repair its explicit LAN destination. New rows keep the
    enrolled name and allocator port.
    """
    data = _load_enrolled_client_state(root, state)
    if not isinstance(data, dict):
        return []
    services = data.get("services") or {}
    if not isinstance(services, dict) or not services:
        return []
    endpoint_host = str(data.get("public_hostname") or data.get("frp_server") or "").strip()
    identity = load_agent_identity(root)
    self_destination = identity.get("hostname") or identity.get("label") or "this-host"
    self_client_id = str(identity.get("machine_id") or "").strip() or None
    results = []
    wrote = False
    now = utc_now_iso()
    for sid, rec in services.items():
        if not isinstance(rec, dict):
            continue
        if rec.get("v24_remote_service"):
            continue
        sid_s = str(rec.get("id") or sid).strip()
        if not sid_s or sid_s.lower().startswith("rs-"):
            continue
        try:
            name = validate_public_name(sid_s.lower(), "Remote Service name")
        except ControlPlaneError:
            continue
        if pending_web_agent_record(plane_db,name):
            # A synchronized FQDN identity or retained retirement takes
            # precedence over historical enrollment Port seed material.
            continue
        preset = str(rec.get("preset") or "tcp").strip().lower()
        service_obj = preset if preset in ("ssh", "http", "https", "tcp") else "tcp"
        enabled = rec.get("enabled", True) is not False
        # Prefer the enrolled public port so Zero-Touch keeps the allocator
        # reservation (enrolled_port) instead of minting a new endpoint.
        enrolled_port = None
        try:
            if rec.get("remote_port") is not None:
                enrolled_port = int(rec.get("remote_port"))
        except (TypeError, ValueError):
            enrolled_port = None
        existing = plane_db.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if existing is not None:
            own_names = {'this-host', 'this_host', 'self', str(self_destination).lower()}
            if (not existing['enrollment_seed'] or existing['delete_pending']
                    or str(existing['destination'] or '').lower() not in own_names
                    or (existing['destination_client_id']
                        and str(existing['destination_client_id']) != self_client_id)):
                continue
            explicit_target = (rec.get('target_host') if rec.get('target_mode') == 'routed'
                               else None) or rec.get('local_ip') or '127.0.0.1'
            _target, target_object = ensure_enrolled_destination_object(plane_db, explicit_target)
            if not target_object:
                continue
            with plane_db.batch():
                current = plane_db.conn.execute(
                    "SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE",
                    (name,),
                ).fetchone()
                if current is None or any(
                    current[key] != existing[key]
                    for key in ("destination", "destination_client_id", "status", "reason",
                                "endpoint_port", "service_object", "enabled", "enrollment_seed",
                                "delete_pending", "runtime_verified")
                ):
                    continue
                status = 'DEGRADED' if current['enabled'] else 'DISABLED'
                reason = 'Runtime activation pending.' if current['enabled'] else ''
                _transitions.transition(
                    plane_db.conn, "agent_remote_services", name,
                    frm=str(current["status"] or "").upper(),
                    frm_reason=str(current["reason"] or ""),
                    to=status, reason=reason,
                    updates={"destination": target_object,
                             "destination_client_id": None,
                             "runtime_verified": 0, "updated_at": now},
                )
            wrote = True
            results.append({'seeded': False, 'repaired': True, 'view': {
                'name': name, 'destination': target_object, 'status': status, 'reason': reason,
                'endpoint': '%s:%s' % (current['endpoint_host'] or '', current['endpoint_port']),
                'endpoint_port': current['endpoint_port'], 'service': current['service_object'],
                'enabled': bool(current['enabled'])}})
            continue
        explicit_target = (rec.get('target_host') if rec.get('target_mode') == 'routed'
                           else None) or rec.get('local_ip') or '127.0.0.1'
        _target, target_object = ensure_enrolled_destination_object(plane_db, explicit_target)
        seed_destination = target_object or self_destination
        seed_destination_client_id = None if target_object else self_client_id
        default_ports = {'ssh': 22, 'http': 80, 'https': 443}
        enrolled_target_port = int(rec.get('local_port') or default_ports.get(service_obj) or 0)
        service_obj = ensure_enrolled_service_object(plane_db, service_obj, enrolled_target_port)['name']
        if enrolled_port is not None:
            endpoint_port = enrolled_port
            pending = 0
        else:
            endpoint_port = None
            pending = 1
        # Local target reachability is not relay verification. A new seed
        # stays runtime-pending until apply/verification promotes it.
        if not enabled:
            status, reason = "DISABLED", ""
        elif endpoint_port is None:
            status, reason = "DEGRADED", "Endpoint allocation is pending."
        else:
            status, reason = "DEGRADED", "Runtime activation pending."
        host = endpoint_host or ""
        with plane_db.batch():
            plane_db.conn.execute(
                "INSERT INTO agent_remote_services"
                "(name, destination, destination_client_id, service_object, enabled, status, "
                "endpoint_host, endpoint_port, pending_allocation, delete_pending, pool_class, "
                "reason, updated_at, enrollment_seed) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'normal', ?, ?, 1)",
                (
                    name,
                    seed_destination,
                    seed_destination_client_id,
                    service_obj,
                    1 if enabled else 0,
                    status,
                    host or None,
                    endpoint_port,
                    pending,
                    reason,
                    now,
                ),
            )
        wrote = True
        endpoint = (
            "Pending allocation"
            if pending or endpoint_port is None
            else "%s:%s" % (host or "pending", endpoint_port)
        )
        results.append(
            {
                "seeded": True,
                "view": {
                    "name": name,
                    "status": status,
                    "reason": reason,
                    "endpoint": endpoint,
                    "endpoint_port": endpoint_port,
                    "service": service_obj,
                    "enabled": enabled,
                    "destination": seed_destination,
                },
            }
        )
    if wrote:
        _commit_if_autonomous(plane_db)
    return results


def activate_enrolled_services_as_remote_services(
    *,
    root: Optional[str] = None,
    state: Optional[dict] = None,
    runtime_verified: bool = False,
) -> list:
    """Promote enrolled client-state services into Agent Remote Services.

    Reuses allocated public ports when present. Returns a list of result
    dicts (may be empty). ``runtime_verified`` records explicit relay-proxy
    verification that already succeeded; a local target socket is not enough.
    """
    data = _load_enrolled_client_state(root, state)
    if not isinstance(data, dict):
        return []
    from drlink_control_plane import ControlPlane

    plane = ControlPlane(root)
    results = project_enrolled_services_into_agent_catalog(plane, root=root, state=data)
    if runtime_verified and results:
        runtime_ok = True
        runtime_error = ""
        try:
            import drlink_v24_runtime as runtime

            # A successful enrollment-time proxy check proves the bootstrap
            # generation only. Once the service is projected into the v2.4
            # catalog, render and verify that authoritative runtime generation
            # before advertising HEALTHY. Unit tests may explicitly disable
            # activation and keep the historical verified shortcut.
            if runtime.runtime_should_apply():
                applied = runtime.apply_agent_runtime(plane, root=root)
                runtime_ok = bool(applied.get("ok"))
                runtime_error = str(applied.get("error") or "")
        except Exception as exc:
            runtime_ok = False
            runtime_error = str(exc)

        now = utc_now_iso()
        for item in results:
            view = item.get("view") or {}
            name = view.get("name")
            if not name or not view.get("enabled") or view.get("endpoint_port") is None:
                continue
            if runtime_ok:
                _transition_agent_remote_service(
                    plane, name, "HEALTHY", "",
                    updates={"runtime_verified": 1, "updated_at": now},
                    expected={"delete_pending": 0, "enabled": 1,
                              "pending_allocation": 0,
                              "reason": ("Runtime activation pending.", "")})
            else:
                reason = runtime_error or "Runtime activation could not be verified."
                _transition_agent_remote_service(
                    plane, name, "DEGRADED", reason[:500],
                    updates={"runtime_verified": 0, "updated_at": now},
                    expected={"delete_pending": 0, "enabled": 1})
            row = plane.conn.execute(
                "SELECT status, reason FROM agent_remote_services WHERE name = ? COLLATE NOCASE",
                (name,),
            ).fetchone()
            if row is not None:
                view["status"] = row["status"]
                view["reason"] = row["reason"] or ""
        _commit_if_autonomous(plane)
    if results and detect_server_reachable(plane, root):
        _push_agent_remote_service_status(plane, root=root)
    return results


def format_show_status(role: str, plane_db=None) -> str:
    lines = [
        "Data Relay Link",
        "",
        "Role: %s" % role_label(role),
        "",
    ]
    if role == "server" and plane_db is not None:
        policies = []
        configured = False
        for family in ("remote", "internet", "ai"):
            pol = get_access_policy(plane_db, family)
            title = {"remote": "Remote Access", "internet": "Internet Access", "ai": "AI Access"}[family]
            if pol["mode"] is None:
                policies.append("  %s: No Policy (%s)" % (title, {
                    "disabled": "STOPPED, DENY", "bypassed": "BYPASSED, ALLOW ALL"}.get(pol["enforcement"], "DENY")))
            else:
                configured = True
                mode = str(pol["mode"] or "").lower()
                if family in ("internet", "ai") and mode != "whitelist":
                    policies.append(
                        "  %s: %s / FAIL CLOSED (UNSUPPORTED MODE)"
                        % (title, str(pol["mode"]).upper())
                    )
                else:
                    policies.append(
                        "  %s: %s / %s"
                        % (title, str(pol["mode"]).upper(), str(pol["enforcement"]).upper())
                    )
        if not configured:
            lines.extend(
                [
                    "No access policies are currently configured.",
                    "Remote Access default policy: ALLOW for explicitly published services.",
                    "Internet Access default: DENY ALL.",
                    "AI Access default: DENY ALL after authentication.",
                    "",
                    "Access policies:",
                    "  Remote Access",
                    "  Internet Access",
                    "  AI Access",
                    "",
                    "Policy modes:",
                    "  Remote Access — Blacklist or Whitelist",
                    "  Internet Access — Whitelist only",
                    "  AI Access — Whitelist only",
                    "",
                    "Reusable objects:",
                    "  Network Objects / Groups",
                    "  Service Objects / Groups",
                    "  Permission Objects / Groups",
                    "",
                    "Objects can also be created while creating a rule.",
                    "",
                    "Type:",
                    "  menu",
                    "  help",
                ]
            )
        else:
            lines.append("Access policies:")
            lines.extend(policies)
    elif role == "agent":
        lines.append("Agent Host local configuration.")
        lines.append("Use: show remote-services")
    return "\n".join(lines) + "\n"


def format_show_agent(root: Optional[str] = None) -> str:
    """Canonical Agent Host ``show agent`` read-only view."""
    identity = load_agent_identity(root)
    runtime = probe_agent_runtime_unit(root=root)
    autostart = "unknown"
    try:
        import platform
        import subprocess

        if platform.system().lower() == "darwin":
            # launchctl persists its enabled bit separately from process
            # liveness. "print-disabled system" is the same authority used by
            # the macOS lifecycle CLI; true means autostart is disabled.
            proc = subprocess.run(
                ["launchctl", "print-disabled", "system"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                universal_newlines=True,
                check=False,
            )
            if proc.returncode == 0:
                label = re.escape(
                    os.environ.get("FRP_MACOS_LAUNCHD_LABEL")
                    or "com.datarelay.drlink.frpc"
                )
                match = re.search(
                    r'"' + label + r'"\s*=>\s*(true|false|disabled|enabled)\b',
                    proc.stdout or "",
                    flags=re.IGNORECASE,
                )
                if match:
                    autostart = (
                        "disabled" if match.group(1).lower() in ("true", "disabled") else "enabled"
                    )
        else:
            proc = subprocess.run(
                ["systemctl", "is-enabled", "drlink-client.service"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                universal_newlines=True,
                check=False,
            )
            if proc.returncode == 0:
                autostart = (proc.stdout or "").strip() or "enabled"
            elif (proc.stdout or "").strip():
                autostart = (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        autostart = "unknown"
    if os.environ.get("FRP_SKIP_SYSTEMD") == "1" or os.environ.get("FRP_CLIENT_TEST_ROOT"):
        autostart = os.environ.get("FRP_CLIENT_TEST_AUTOSTART", "unknown")
    if autostart in ("enabled", "alias", "static", "indirect"):
        autostart = "enabled"
    elif autostart in ("disabled", "masked", "masked-runtime"):
        autostart = "disabled"
    else:
        autostart = "unavailable (supervisor state not verified)"
    server = ""
    for path in _agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", root
    ):
        try:
            if not path.is_file():
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            server = str(data.get("frp_server") or data.get("allocator_url") or "").strip()
            break
    lines = [
        "Data Relay Link",
        "",
        "Role: Agent Host",
        "",
        "Server connection : %s" % (server or "not configured"),
        "Hostname          : %s" % (identity.get("hostname") or identity.get("label") or "-"),
        "Machine ID        : %s" % (identity.get("machine_id") or "-"),
        "Agent runtime     : %s" % (runtime.get("level") or "Unknown"),
        "Runtime detail    : %s" % (runtime.get("detail") or "-"),
        "Autostart         : %s" % autostart,
        "",
        "Remote Services:",
        "  show remote-services",
    ]
    return "\n".join(lines) + "\n"


def parse_kv_tokens(
    tokens: list[str],
    *,
    allowed: Optional[set[str] | frozenset[str] | tuple[str, ...]] = None,
    resource: str = "",
    allowed_hint: str = "",
) -> dict[str, str]:
    """Parse `key value` pairs with strict duplicate / unknown / flag rules.

    Public one-shot setters must pass ``allowed`` so typos cannot silently
    drop fields. Duplicate keys and contradictory enabled/disabled flags are
    always rejected before any authoritative mutation.
    """
    out: dict[str, str] = {}
    i = 0
    flags = {"enabled", "disabled"}
    seen_enabled_flag = False
    allowed_set = set(allowed) if allowed is not None else None
    title = str(resource or "Command").strip() or "Command"
    while i < len(tokens):
        key = str(tokens[i]).strip().lower()
        if key in flags:
            if seen_enabled_flag or "enabled" in out:
                raise ControlPlaneError(
                    "ERROR:\nContradictory or duplicate enabled/disabled flags.\n\n"
                    "No changes were applied."
                )
            if allowed_set is not None and "enabled" not in allowed_set:
                hint = allowed_hint or ", ".join(sorted(allowed_set))
                raise ControlPlaneError(
                    "ERROR:\n%s does not accept '%s'.\n\nUse: %s\n\nNo changes were applied."
                    % (title, key, hint)
                )
            out["enabled"] = "yes" if key == "enabled" else "no"
            seen_enabled_flag = True
            i += 1
            continue
        if i + 1 >= len(tokens):
            raise ControlPlaneError(
                cli_error("Incomplete argument: %s" % key)
            )
        if key in out:
            raise ControlPlaneError(
                "ERROR:\nDuplicate field '%s'.\n\nNo changes were applied." % key
            )
        if allowed_set is not None and key not in allowed_set:
            hint = allowed_hint or ", ".join(sorted(allowed_set))
            raise ControlPlaneError(
                "ERROR:\n%s does not accept '%s'.\n\nUse: %s\n\nNo changes were applied."
                % (title, key, hint)
            )
        out[key] = tokens[i + 1]
        i += 2
    return out


def parse_csv_list(value: str) -> list[str]:
    return [p.strip() for p in str(value or "").split(",") if p.strip()]

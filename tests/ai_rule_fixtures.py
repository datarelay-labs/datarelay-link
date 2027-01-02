"""Writes AI rule rows that no command writes: path scopes alone, and the rules of 2.3."""
import uuid

import drlink_v24 as v24
from drlink_control_db import utc_now_iso
from drlink_control_plane import ControlPlaneError


def set_ai_policy_path_scopes(plane, rule_name, patterns):
    row = plane.conn.execute(
        "SELECT id FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rule_name,)).fetchone()
    if not row:
        raise ControlPlaneError("Rule '%s' was not found." % rule_name)
    cleaned = v24._replace_ai_policy_path_scopes(plane, row["id"], patterns)
    v24._commit_if_autonomous(plane)
    return cleaned


def seed_legacy_ai_rule(plane, name, principal, target_kind, target_id, *, action="allow", capabilities=(), paths=()):
    """A rule as 2.3 stored it. 2.4 keeps it for the record and never evaluates it."""
    rule, now = str(uuid.uuid4()), utc_now_iso()
    principal_id = plane.conn.execute(
        "SELECT id FROM ai_principals WHERE name = ? COLLATE NOCASE", (principal,)).fetchone()["id"]
    plane.conn.execute(
        "INSERT INTO ai_access_rules(id, name, position, principal_id, action, enabled, description, row_version, "
        "created_at, updated_at) VALUES (?, ?, (SELECT COALESCE(MAX(position), 0) + 10 FROM ai_access_rules), ?, ?, 1, '', 1, ?, ?)",
        (rule, name, principal_id, action, now, now))
    plane.conn.execute("INSERT INTO ai_rule_targets(rule_id, target_kind, target_id) VALUES (?, ?, ?)",
                       (rule, target_kind, target_id))
    for capability in capabilities:
        plane.conn.execute("INSERT INTO ai_rule_capabilities(rule_id, capability) VALUES (?, ?)", (rule, capability))
    for pattern in paths:
        plane.conn.execute("INSERT INTO ai_path_scopes(rule_id, pattern) VALUES (?, ?)", (rule, pattern))
    plane.conn.commit()

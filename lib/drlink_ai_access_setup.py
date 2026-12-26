#!/usr/bin/env python3
"""AI Access for people: from an AI Identity to a Rule, and which hosts are ready now.

The Wizard only puts together what ``set ai-access`` stores. Who may do what is
decided by the same resolver as before; ``readiness`` explains its answer for each
host in the words an operator can act on, and never says that a command has run.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import drlink_v24 as v24
import drlink_v24_wizard as wizard
from drlink_control_db import AGENT_EXECUTION_KEY, AGENT_PLATFORM_KEY, ControlPlaneError
from drlink_v24_wizard import (
    DraftObject, WizardCancelled, WizardSession, _ask_choice, _ask_expires, _ask_several, _ask_text,
    _ask_yes_no, _emit, settle)

HOST_DEFAULT = {"mode": "host-default"}
READ_ONLY = frozenset({"host-info", "process-read", "file-read"})
# Label, Permission Object, its permissions, and what it means for the hosts.
PROFILES = (
    ("Read Only", "profile-read-only", READ_ONLY,
     "look at host information, processes and files; change nothing"),
    ("Run Commands", "profile-run-commands", READ_ONLY | {"command-exec"},
     "Read Only, and run commands with all rights of the OS account; commands can change the host"),
    ("Run Commands & Manage Files", "profile-full-management", frozenset(v24.PERMISSIONS),
     "Run Commands, and write, upload, download and delete files"),
)
CUSTOM = "Custom (Advanced)"
TARGET_SERVER = "This DRLink Server (MCP Server)"
TARGET_ALL = "All Trusted Managed Hosts"
TARGET_HOST = "Individual Managed Host"
TARGET_GROUP = "Managed Host Group"
TARGET_NETWORK = "Network Group with Managed Hosts (existing policy object)"
APPROVED_PATHS = ["/**"]
APPROVED_PATHS_TEXT = "the directories approved on each host"
_WORDS = {
    "host-info": "host information", "process-read": "list processes", "file-read": "read files",
    "command-exec": "run commands", "file-write": "write and delete files", "file-upload": "upload files",
    "file-download": "download files"}


# -- what is there ----------------------------------------------------------
def managed_hosts(plane) -> list:
    """Current trusted Managed Hosts: (object name, client row), by name."""
    return [(row["object_name"], row) for row in plane.conn.execute(
        "SELECT c.*, o.name AS object_name FROM objects o JOIN managed_endpoints e ON e.object_id=o.id "
        "JOIN clients c ON c.id=e.client_id WHERE o.type='managed_endpoint' AND o.origin='managed' "
        "AND o.status='active' AND c.trust_status='trusted' "
        "AND lower(c.status) NOT IN ('retired','removed','deleted') ORDER BY o.name COLLATE NOCASE")]


def verified_identities(plane) -> list:
    return [row["name"] for row in plane.conn.execute(
        "SELECT name FROM ai_principals WHERE name != '__oauth_unbound__' AND enabled=1 "
        "AND lower(credential_status) IN ('verified','active') ORDER BY name COLLATE NOCASE")]


def is_verified(plane, name) -> bool:
    return str(name).casefold() in {item.casefold() for item in verified_identities(plane)}


def _platform(plane, client) -> str:
    row = plane.conn.execute("SELECT value FROM system_meta WHERE key=?", (AGENT_PLATFORM_KEY + client["id"],)).fetchone()
    return "windows" if client["ai_executor_platform"] == "windows" else str(row[0]) if row else "linux"


def reported_profile(client):
    """The accounts approved on a host, as its Agent reported them; None without an approval."""
    if client["ai_execution_version"] != 1 or not client["ai_execution_profile_json"] or not client["ai_execution_enrollment"]:
        return None
    return v24.normalize_approved_execution_profile(json.loads(client["ai_execution_profile_json"]))


def _refused_accounts(plane, client) -> dict:
    """Approved accounts that the host refuses now, with its reason; empty from an Agent that does not report it."""
    row = plane.conn.execute("SELECT value FROM system_meta WHERE key=?", (AGENT_EXECUTION_KEY + client["id"],)).fetchone()
    return json.loads(row[0])["refused"] if row else {}


# -- readiness --------------------------------------------------------------
READY = "READY"
APPROVE_THERE = "sudo drlink system execution"


def _entry(host, access, account, state, where="", command="", detail=""):
    return {"host": host, "access": access, "run_as": account or "-", "state": state, "where": where,
            "command": command, "detail": detail}


def host_readiness(plane, host, client, *, execution, capabilities, patterns, rule="") -> dict:
    """What still stands between a Rule that covers this host and a command that runs there."""
    from drlink_control_db import execution_exception, utc_now_iso
    from drlink_control_plane import posix_execution_path_allowed

    edit = ("sudo drlink set ai-access %s" % rule).strip()
    needs_account = bool(set(capabilities) - {"host-info"})
    online = plane.managed_host_connectivity(client) == "connected"
    if not needs_account:
        return _entry(host, "Allowed", None, READY if online else "HOST OFFLINE", "" if online else host,
                      "" if online else "sudo drlink show status")
    system = _platform(plane, client)
    if system == "macos":
        return _entry(host, "Denied", None, "NOT SUPPORTED ON MACOS", detail="AI commands do not run on macOS hosts in this version.")
    if system == "windows":
        if execution is not None:
            return _entry(host, "Denied", None, "WINDOWS NEEDS ITS OWN RULE", "this Server", "sudo drlink set ai-access",
                          "Choose Individual Managed Host for a Windows host.")
        account = "Agent's Windows profile"
        if not online:
            return _entry(host, "Allowed", account, "HOST OFFLINE", host, "drlink show status")
        if plane.ai_executor_status(client) != "ready":
            return _entry(host, "Allowed", account, "LOCAL APPROVAL REQUIRED", host, "drlink system execution configure")
        return _entry(host, "Allowed", account, READY)
    if client["ai_execution_version"] == 0:
        exception = execution_exception(plane.conn, client["id"], utc_now_iso())
        if exception and execution is None:
            return _entry(host, "Allowed", exception["account"], READY if online else "HOST OFFLINE")
        return _entry(host, "Allowed", None, "AGENT UPDATE REQUIRED", host, "sudo drlink system update product",
                      "This Agent is from before execution approvals.")
    if execution is None:
        return _entry(host, "Denied", None, "RULE NAMES NO ACCOUNT", "this Server", edit, "Open the Rule and apply it once more.")
    profile = reported_profile(client)
    refused = _refused_accounts(plane, client)
    if profile is None:
        if refused:
            account = sorted(refused)[0]
            return _entry(host, "Allowed", account, "ACCOUNT CHANGED", host, APPROVE_THERE, "%s: %s." % (account, refused[account]))
        ended = plane.conn.execute("SELECT 1 FROM system_meta WHERE key=?",
                                   (v24.EXECUTION_ENDED_KEY + client["id"],)).fetchone() is not None
        return _entry(host, "Allowed", None, "LOCAL APPROVAL WITHDRAWN" if ended else "LOCAL APPROVAL REQUIRED", host, APPROVE_THERE)
    account = profile["default"] if execution == HOST_DEFAULT else execution["default"]
    spec = profile["accounts"].get(account)
    if spec is None:
        return _entry(host, "Allowed", account, "ACCOUNT NOT APPROVED THERE", host, APPROVE_THERE)
    if account in refused:
        return _entry(host, "Allowed", account, "ACCOUNT CHANGED", host, APPROVE_THERE, "%s: %s." % (account, refused[account]))
    if spec["administrative"] and (execution == HOST_DEFAULT or set(capabilities) <= READ_ONLY):
        return _entry(host, "Denied", account, "DEFAULT ACCOUNT IS AN ADMINISTRATOR", "this Server", edit,
                      "An administrator is used only when a Rule for this one host names it.")
    if set(capabilities) & {"command-exec"} and not posix_execution_path_allowed(spec["cwd"], patterns):
        return _entry(host, "Allowed", account, "START DIRECTORY NOT ALLOWED", "this Server", edit,
                      "%s is outside the directories of this Rule." % spec["cwd"])
    if set(capabilities) & v24.FILE_PERMISSIONS and not _paths_overlap(patterns, spec["roots"]):
        return _entry(host, "Allowed", account, "NO COMMON DIRECTORY", "this Server", edit,
                      "The Rule's directories and those approved on the host (%s) do not overlap." % ", ".join(spec["roots"]))
    if not online:
        return _entry(host, "Allowed", account, "HOST OFFLINE", host, "sudo drlink show status")
    if plane.ai_executor_status(client) != "ready":
        return _entry(host, "Allowed", account, "WAITING FOR THE AGENT", host, "sudo drlink system diagnostics",
                      "Its AI worker reports within a minute after an approval or a start.")
    return _entry(host, "Allowed", account, READY)


def _paths_overlap(patterns, roots) -> bool:
    def base(pattern):
        return (pattern[:-3] if pattern.endswith("/**") else pattern).rstrip("/") + "/"
    for pattern in patterns:
        for root in roots:
            one, two = base(pattern), root.rstrip("/") + "/"
            if one.startswith(two) or pattern.endswith("/**") and two.startswith(one):
                return True
    return False


def server_readiness(plane, *, execution, capabilities, rule="") -> dict:
    name = "this Server"
    if not set(capabilities) - {"host-info"}:
        return _entry(name, "Allowed", None, READY)
    accounts = plane.native_mcp_local_accounts()
    refused = (plane._native_mcp_approved_snapshot()[0] or {}).get("refused") or {}
    chosen = None if execution in (None, HOST_DEFAULT) else execution["default"]
    if chosen in refused or refused and not accounts:
        account = chosen if chosen in refused else sorted(refused)[0]
        return _entry(name, "Allowed", account, "ACCOUNT CHANGED", name, APPROVE_THERE, "%s: %s." % (account, refused[account]))
    if not accounts:
        return _entry(name, "Allowed", None, "LOCAL APPROVAL REQUIRED", name, APPROVE_THERE)
    if execution is None:
        return _entry(name, "Denied", None, "RULE NAMES NO ACCOUNT", name, ("sudo drlink set ai-access %s" % rule).strip())
    account = None if execution == HOST_DEFAULT else execution["default"]
    if account not in accounts:
        return _entry(name, "Allowed", account, "ACCOUNT NOT APPROVED THERE", name, APPROVE_THERE)
    return _entry(name, "Allowed", account, READY)


def rule_hosts(plane, kind, ref) -> list:
    return [(name, client) for name, client in managed_hosts(plane) if v24._ref_name_match(plane, kind, ref, name)]


def rule_readiness(plane, row) -> list:
    """Each target of a stored Rule, as if the Rule itself were in effect (``rule_obstacle`` says when it is not)."""
    capabilities = v24._ai_rule_permissions(plane, row)
    execution = v24.ai_rule_execution(row)
    if execution is None and row["execution_carried"]:
        execution = HOST_DEFAULT
    if row["destination_ref_kind"] == "server":
        return [server_readiness(plane, execution=execution, capabilities=capabilities, rule=row["name"])]
    patterns = v24.list_ai_policy_path_scopes(plane, row["name"])
    return [host_readiness(plane, name, client, execution=execution, capabilities=capabilities, patterns=patterns, rule=row["name"])
            for name, client in rule_hosts(plane, row["destination_ref_kind"], row["destination_ref_id"])]


def rule_obstacle(plane, row) -> str:
    """Why this Rule opens nothing at all now, with the command that changes it; empty when it is in effect."""
    import drlink_rule_expiry as expiry

    policy = v24.get_access_policy(plane, "ai")
    owner = plane.conn.execute("SELECT name,enabled,credential_status FROM ai_principals WHERE id=?",
                               (row["source_identity_id"],)).fetchone()
    if owner is None or not owner["enabled"] or str(owner["credential_status"]).lower() not in ("verified", "active"):
        return "AI Identity %s is not authenticated. Next on this Server: sudo drlink set ai-identity %s" % (
            owner["name"] if owner else "-", owner["name"] if owner else "<NAME>")
    if not row["enabled"]:
        return "The Rule is disabled. Next on this Server: sudo drlink set ai-access %s enabled" % row["name"]
    if not expiry.rule_in_effect(row):
        return "The Rule has expired. Next on this Server: sudo drlink set ai-access %s expires never" % row["name"]
    if v24.effective_policy_result(policy["mode"], policy["enforcement"], True, plane="ai") != "ALLOW":
        return "AI Access enforcement is off, which denies everything. Next on this Server: sudo drlink set ai-access enabled"
    return ""


def readiness_text(entries, *, none="No current Managed Host is covered. A host that joins the target is covered at once.") -> str:
    if not entries:
        return none + "\n"
    rows = [("Host", "Access", "Run As", "Readiness")] + [
        (e["host"], e["access"], e["run_as"], e["state"]) for e in entries]
    width = [max(len(str(row[i])) for row in rows) for i in range(3)]
    text = "".join("%s  %s  %s  %s\n" % (row[0].ljust(width[0]), row[1].ljust(width[1]), row[2].ljust(width[2]), row[3])
                   for row in rows)
    steps = {}
    for entry in entries:
        if entry["state"] != READY and (entry["command"] or entry["detail"]):
            steps.setdefault((entry["where"], entry["command"], entry["detail"]), None)
    for where, command, detail in steps:
        text += "\n" + ("Next on %s: %s\n" % (where, command) if command else "") + (detail + "\n" if detail else "")
    return text


def show_rule_readiness(plane, row) -> str:
    obstacle = rule_obstacle(plane, row)
    text = "\nReadiness (stored approvals and the last Agent reports; no command was run):\n"
    entries = rule_readiness(plane, row)
    owner = plane.conn.execute("SELECT name FROM ai_principals WHERE id=?", (row["source_identity_id"],)).fetchone()
    runs = "".join("  %s: %s\n" % (e["host"], _last_run(plane, owner["name"] if owner else "", e["host"])) for e in entries)
    return text + ("Not in effect: %s\n" % obstacle if obstacle else "") + readiness_text(entries) + (
        "\nLast real operation of this AI Identity (AI Access Log):\n" + runs if runs else "")


def access_diagnostics(plane) -> str:
    """Each Rule with its hosts, for ``system diagnostics mcp``. It belongs to the CLI: no service loads it."""
    lines = ["", "AI Access by Rule and host", "--------------------------"]
    rules = plane.conn.execute("SELECT * FROM ai_policy_rules ORDER BY name COLLATE NOCASE").fetchall()
    for rule in rules:
        lines.append("Rule %s" % rule["name"])
        lines.extend("  " + line if line else "" for line in show_rule_readiness(plane, rule).strip("\n").split("\n"))
    if not rules:
        lines.append("No Rule: every AI operation is refused. Next on this Server: sudo drlink set ai-access")
    return "\n".join(lines) + "\n"


def _last_run(plane, identity, host) -> str:
    """The latest operation that was really asked for, as the AI Access Log has it. READY alone proves none."""
    row = plane.conn.execute(
        "SELECT timestamp, capability, result FROM ai_activity WHERE principal_name=? COLLATE NOCASE AND endpoint_name=? "
        "COLLATE NOCASE AND result!='DISPATCHING' AND capability NOT IN ('list_hosts','get_host','get_server','get_system_info') "
        "ORDER BY id DESC LIMIT 1", (identity, v24.SERVER_SELF_TARGET if host == "this Server" else host)).fetchone()
    return "%s %s %s" % (row["timestamp"], row["capability"], "succeeded" if row["result"] == "ALLOW" else row["result"]) if row else "none yet"


def show_host_access(plane, client) -> str:
    """For one Managed Host: which AI Identities reach it, and whether a command could run."""
    name = next((name for name, row in managed_hosts(plane) if row["id"] == client["id"]), None)
    if name is None:
        return ""
    lines = []
    for row in plane.conn.execute("SELECT * FROM ai_policy_rules ORDER BY name COLLATE NOCASE").fetchall():
        if not v24._ref_name_match(plane, row["destination_ref_kind"], row["destination_ref_id"], name):
            continue
        entry = next(e for e in rule_readiness(plane, row) if e["host"] == name)
        owner = plane.conn.execute("SELECT name FROM ai_principals WHERE id=?", (row["source_identity_id"],)).fetchone()
        obstacle = rule_obstacle(plane, row)
        lines.append("  %s through Rule %s: %s%s" % (
            owner["name"] if owner else "-", row["name"],
            "not in effect. " + obstacle if obstacle else "%s as %s" % (entry["state"], entry["run_as"]),
            ". Next on %s: %s" % (entry["where"], entry["command"]) if not obstacle and entry["command"] else ""))
    return "\nAI Access:\n" + ("\n".join(lines) or "  No Rule covers this host. Next on this Server: sudo drlink set ai-access") + "\n"


def explain_denial(plane, identity, destination) -> str:
    """Where one missing step is for an identity that asked for this destination; empty when a Rule covers it and is ready."""
    owner = plane.get_principal(identity)
    if owner is None or not is_verified(plane, identity):
        return "The AI Identity is not authenticated. Next on this Server: sudo drlink set ai-identity %s" % identity
    rows = plane.conn.execute("SELECT * FROM ai_policy_rules WHERE source_identity_id=? ORDER BY name COLLATE NOCASE",
                              (owner["id"],)).fetchall()
    covering = [row for row in rows if v24._ref_name_match(plane, row["destination_ref_kind"], row["destination_ref_id"], destination)]
    if not covering:
        groups = [row["name"] for row in rows if row["destination_ref_kind"] == v24.MANAGED_HOST_GROUP_KIND]
        text = "No Rule of this AI Identity covers %s. Next on this Server: sudo drlink set ai-access" % destination
        if groups:
            text += "\nIt is not in the group of Rule %s. To add it: sudo drlink set managed-host %s" % (", ".join(groups), destination)
        return text
    blocked = [rule_obstacle(plane, row) for row in covering]
    if all(blocked):
        return "\n".join(dict.fromkeys(blocked))
    entries = [e for row in covering for e in rule_readiness(plane, row) if e["host"].casefold() in (
        destination.casefold(), "this server" if destination == v24.SERVER_SELF_TARGET else "")]
    if any(e["state"] == READY for e in entries):
        return ""
    return "\n".join(dict.fromkeys("%s. Next on %s: %s" % (e["state"].capitalize(), e["where"], e["command"])
                                   for e in entries if e["command"]))


# -- the Wizard -------------------------------------------------------------
class _Unfinished(Exception):
    """The sign-in did not end with a verified AI Identity; what to do is already said."""


def _identity_step(plane, io, given):
    if given is not None:
        found = next((name for name in verified_identities(plane) if name.casefold() == given.casefold()), None)
        if found is None:
            raise ControlPlaneError("Preselected AI Identity is no longer verified.")
        return found
    _emit(io, "AI Access starts with an AI Identity that is connected and authenticated.")
    known = verified_identities(plane)
    if known:
        _emit(io, "Choose one that is verified, or connect a new one first.")
    else:
        _emit(io, "None is verified yet. Connect one now; this Wizard then goes on with it.")
    new = "Connect a new AI Identity (sign in from the AI client)"
    choice = _ask_choice(io, "AI Identity", ["%s \u2014 verified" % name for name in known] + [new],
                         aliases={name.casefold(): "%s \u2014 verified" % name for name in known})
    if choice != new:
        return choice.rsplit(" \u2014 ", 1)[0]
    def connect(io):
        name = wizard._name_step(plane, io, "ai-identity")
        wizard.run_ai_identity_wizard(plane, name, io=io, offer_rule=False)
        return name
    name = wizard.aside(io, connect, answer=lambda name: "%s \u2014 verified" % name)
    if not is_verified(plane, name):
        _emit(io, "")
        _emit(io, "AI Identity %s is not authenticated, so no AI Access Rule was created." % name)
        _emit(io, "Finish the sign-in in the AI client, then: sudo drlink set ai-access")
        raise _Unfinished()
    _emit(io, "")
    _emit(io, "AI Identity %s is verified. Now choose what it may reach." % name)
    return plane.get_principal(name)["name"]


def _existing_rule_step(plane, io, identity):
    rules = [row["name"] for row in plane.conn.execute(
        "SELECT r.name FROM ai_policy_rules r JOIN ai_principals p ON p.id=r.source_identity_id "
        "WHERE p.name=? COLLATE NOCASE ORDER BY r.name COLLATE NOCASE", (identity,))]
    if not rules:
        return None
    add = "Add access to another target"
    choice = _ask_choice(io, "%s already has access" % identity, [add] + ["Change %s (%s)" % (
        name, _stored_target(plane, name)["label"]) for name in rules])
    return None if choice == add else next(name for name in rules if choice.startswith("Change %s (" % name))


def _target(kind, label, destination, ref=None, group=None):
    return {"kind": kind, "label": label, "destination": destination, "ref": ref, "new_group": group}


def _stored_target(plane, name) -> dict:
    row = plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name=? COLLATE NOCASE", (name,)).fetchone()
    kind, ref = row["destination_ref_kind"], row["destination_ref_id"]
    if kind == "server":
        return _target(TARGET_SERVER, TARGET_SERVER, v24.SERVER_SELF_TARGET, (kind, ref))
    if kind == v24.TRUSTED_MANAGED_HOSTS_KIND:
        return _target(TARGET_ALL, TARGET_ALL, v24.TRUSTED_MANAGED_HOSTS_TARGET, (kind, ref))
    if kind == v24.MANAGED_HOST_GROUP_KIND:
        label = v24.list_ai_managed_host_groups(plane).get(ref, "missing group")
        return _target(TARGET_GROUP, "Managed Host Group %s" % label, v24.MANAGED_HOST_GROUP_PREFIX + ref, (kind, ref))
    table = "objects" if kind == "object" else "object_groups"
    found = plane.conn.execute("SELECT name FROM %s WHERE id=?" % table, (ref,)).fetchone()
    label = found["name"] if found else "missing"
    return _target(TARGET_HOST if kind == "object" else TARGET_NETWORK, label, label, (kind, ref))


def _host_choice(plane, name, client):
    profile = reported_profile(client)
    return "%s \u2014 %s, %s" % (name, plane.managed_host_connectivity(client),
                              "runs as %s" % profile["default"] if profile else "no execution account approved yet")


def _new_group(plane, io, taken) -> dict:
    def valid(name):
        from frp_client_registry import validate_group_name
        try:
            validate_group_name(name)
        except ValueError as exc:
            return str(exc)
        return "A group %s exists already. Choose it from the list." % name if name.casefold() in taken else None
    name = _ask_text(io, "New Managed Host Group name", validate=valid)
    hosts = managed_hosts(plane)
    if not hosts:
        _emit(io, "No Managed Host is enrolled yet; the group starts empty.")
        return {"name": name, "members": []}
    labels = {_host_choice(plane, host, client): (host, client["id"]) for host, client in hosts}
    chosen = _ask_several(io, "Managed Hosts in %s" % name, list(labels), none="None for now")
    return {"name": name, "members": [labels[label] for label in chosen]}


def _target_step(plane, io, present=None) -> dict:
    hosts = managed_hosts(plane)
    networks = []
    for group in plane.conn.execute("SELECT id, name FROM object_groups ORDER BY name").fetchall():
        try:
            members = {member["name"] for member in plane._expand_group_members(group["id"], set())}
        except ControlPlaneError as exc:
            _emit(io, "Network Group %s is not offered, its members cannot be read: %s" % (group["name"], exc))
            continue
        if members & {name for name, _client in hosts}:
            networks.append((group["name"], group["id"]))
    kinds = [TARGET_SERVER, TARGET_ALL, TARGET_HOST, TARGET_GROUP] + ([TARGET_NETWORK] if networks else [])
    while True:
        kind = _ask_choice(io, "Access Target", kinds, default=(present or {}).get("kind"), aliases={
            v24.SERVER_SELF_TARGET: TARGET_SERVER, v24.TRUSTED_MANAGED_HOSTS_TARGET: TARGET_ALL})
        if kind == TARGET_SERVER:
            return _target(kind, kind, v24.SERVER_SELF_TARGET, ("server", v24.SERVER_SELF_REF_ID))
        if kind == TARGET_ALL:
            return _target(kind, kind, v24.TRUSTED_MANAGED_HOSTS_TARGET,
                           (v24.TRUSTED_MANAGED_HOSTS_KIND, v24.TRUSTED_MANAGED_HOSTS_REF_ID))
        if kind == TARGET_HOST:
            if not hosts:
                _emit(io, "ERROR: No Managed Host is enrolled. Enroll one first: sudo drlink set enrollment zero-touch")
                continue
            labels = {_host_choice(plane, name, client): name for name, client in hosts}
            name = labels[_ask_choice(io, "Managed Host", list(labels), aliases={
                name.casefold(): label for label, name in labels.items()},
                default=next((label for label, name in labels.items() if name == (present or {}).get("destination")), None))]
            return _target(kind, name, name, ("object", plane.get_object(name)["id"]))
        if kind == TARGET_NETWORK:
            name = _ask_choice(io, "Network Group", [name for name, _gid in networks])
            return _target(kind, "Network Group %s" % name, name, ("group", dict(networks)[name]))
        groups = v24.list_ai_managed_host_groups(plane)
        counts = {gid: sum(1 for name, _c in hosts if v24._ref_name_match(plane, v24.MANAGED_HOST_GROUP_KIND, gid, name)) for gid in groups}
        labels = {"%s \u2014 %d host(s) now" % (label, counts[gid]): gid for gid, label in groups.items()}
        choice = _ask_choice(io, "Managed Host Group", list(labels), allow_create=[("group", "+ Create a new group and choose its hosts")],
                             aliases={groups[gid].casefold(): label for label, gid in labels.items()})
        if choice == "+create:group":
            draft = _new_group(plane, io, {label.casefold() for label in groups.values()})
            return _target(kind, "Managed Host Group %s (new)" % draft["name"], None, None, draft)
        gid = labels[choice]
        return _target(kind, "Managed Host Group %s" % groups[gid], v24.MANAGED_HOST_GROUP_PREFIX + gid,
                       (v24.MANAGED_HOST_GROUP_KIND, gid))


def _target_hosts(plane, target) -> list:
    if target["new_group"] is not None:
        wanted = {client_id for _name, client_id in target["new_group"]["members"]}
        return [(name, client) for name, client in managed_hosts(plane) if client["id"] in wanted]
    return [] if target["ref"][0] == "server" else rule_hosts(plane, *target["ref"])


def _profile_of(capabilities):
    return next((label for label, _name, permissions, _text in PROFILES if permissions == frozenset(capabilities)), None)


def _permission_step(plane, io, present=None) -> dict:
    """{"label", "name", "capabilities", "new"}: an existing definition is used again whenever one fits."""
    labels = {"%s \u2014 %s" % (label, text): (label, name, permissions) for label, name, permissions, text in PROFILES}
    custom = "%s \u2014 choose each permission, or an existing Permission Object or Group" % CUSTOM
    default = None
    if present:
        profile = _profile_of(present["capabilities"])
        default = next((text for text, item in labels.items() if item[0] == profile), custom)
    choice = _ask_choice(io, "Permissions", list(labels) + [custom], default=default, aliases={
        **{item[0].casefold(): text for text, item in labels.items()}, "custom": custom})
    if choice != custom:
        label, name, permissions = labels[choice]
        if present and frozenset(present["capabilities"]) == permissions:
            return present
        return _profile_permission(plane, label, name, permissions)
    stored = [row["name"] for table in ("permission_objects", "permission_groups")
              for row in plane.conn.execute("SELECT name FROM %s ORDER BY name COLLATE NOCASE" % table)
              if row["name"] not in {name for _l, name, _p, _t in PROFILES}]
    each = "Choose each permission"
    texts = {"%s (%s)" % (name, ", ".join(sorted(v24.expand_permissions(plane, name)))): name for name in stored}
    pick = _ask_choice(io, "Custom permissions", [each] + list(texts),
                       aliases={name.casefold(): text for text, name in texts.items()}) if stored else each
    if pick != each:
        return {"label": texts[pick], "name": texts[pick], "capabilities": frozenset(v24.expand_permissions(plane, texts[pick])), "new": False}
    words = {_WORDS[p]: p for p in v24.PERMISSIONS}
    chosen = frozenset(words[text] for text in _ask_several(
        io, "Permissions to allow", list(words),
        chosen=[text for text, p in words.items() if present and p in present["capabilities"]]))
    for name in stored:
        if v24.get_permission_object(plane, name) and frozenset(v24.expand_permissions(plane, name)) == chosen:
            return {"label": name, "name": name, "capabilities": chosen, "new": False}
    label, number = _profile_of(chosen), 1
    if label:
        return _profile_permission(plane, *next(item for item in labels.values() if item[0] == label))
    while v24.get_permission_object(plane, "custom-%d" % number) or v24.get_permission_group(plane, "custom-%d" % number):
        number += 1
    return {"label": "Custom", "name": "custom-%d" % number, "capabilities": chosen, "new": True}


def _profile_permission(plane, label, name, permissions) -> dict:
    """The Permission Object of a profile. An operator's own definition of that name is never replaced."""
    base, number = name, 1
    while True:
        if v24.get_permission_group(plane, name) is None:
            if v24.get_permission_object(plane, name) is None:
                return {"label": label, "name": name, "capabilities": frozenset(permissions), "new": True}
            if frozenset(v24.expand_permissions(plane, name)) == frozenset(permissions):
                return {"label": label, "name": name, "capabilities": frozenset(permissions), "new": False}
        number += 1
        name = "%s-%d" % (base, number)


def _one_client(plane, target):
    if target["kind"] != TARGET_HOST:
        return None
    return next((client for name, client in managed_hosts(plane) if name == target["destination"]), None)


def _account_bound(plane, target) -> bool:
    """False for one host whose executor is not chosen by a Rule: Windows, and an Agent from before approvals."""
    client = _one_client(plane, target)
    return client is None or client["ai_execution_version"] == 1 and _platform(plane, client) != "windows"


def _server_account(plane, io, capabilities, ask):
    """An account approved on this Server itself. The approval on a Managed Host never counts here."""
    management = bool(set(capabilities) - READ_ONLY)
    def usable():
        accounts = plane.native_mcp_local_accounts()
        reader = plane.native_mcp_reader_account() if accounts else None
        return accounts if management else [reader] if reader else []
    eligible = usable()
    if not eligible:
        def approve(io):
            _emit(io, "No OS account of this Server is approved for AI operations%s." % ("" if management else " without administrator rights"))
            if not _ask_yes_no(io, "Approve one now? It is a local approval of this Server only", default=True):
                raise WizardCancelled()
            wizard.run_local_execution_setup(plane, None, io)
        wizard.aside(io, approve)
        eligible = usable()
        if not eligible:
            raise ControlPlaneError("This Server has no approved execution account. No Rule was applied.")
    default = plane.native_mcp_reader_account()
    default = default if default in eligible else eligible[0]
    account = _ask_choice(io, "Run As on this Server", eligible, default=default) if ask and len(eligible) > 1 else default
    extra = [name for name in eligible if ask and management and name != account
             and _ask_yes_no(io, "Also allow %s when the AI client asks for it?" % name, default=False)]
    return {"default": account, "accounts": sorted({account, *extra})}


def _run_as_step(plane, io, target, capabilities, *, ask=False, present=None):
    """The execution binding of the Rule. Without ``ask`` the recommended one, with no question when it is clear."""
    if not set(capabilities) - {"host-info"}:
        return None
    if target["kind"] == TARGET_SERVER:
        return v24.normalize_ai_execution_binding(_server_account(plane, io, capabilities, ask))
    if not _account_bound(plane, target):
        if ask:
            _emit(io, "The account of this host is decided there: an Agent from before approvals and Windows know no account choice.")
        return None
    client = _one_client(plane, target)
    profile = reported_profile(client) if client is not None else None
    if profile is None:
        if ask:
            _emit(io, "Each host uses the default account approved there. Nothing else can be chosen for this target.")
        return dict(HOST_DEFAULT)
    management = bool(set(capabilities) - READ_ONLY)
    names = [name for name, spec in profile["accounts"].items() if management or not spec["administrative"]]
    if not names:
        raise ControlPlaneError("%s has approved administrators only. Read Only needs an ordinary account there: %s" % (
            target["label"], APPROVE_THERE))
    ordinary = not profile["accounts"][profile["default"]]["administrative"]
    if ordinary and not ask:
        return dict(HOST_DEFAULT)
    standard = "The default approved on the host (now %s; recommended)" % profile["default"]
    labels = {"%s%s" % (name, " \u2014 ADMINISTRATOR" if profile["accounts"][name]["administrative"] else ""): name for name in names}
    now = next((label for label, name in labels.items() if present and present != HOST_DEFAULT and name == present["default"]), None)
    choice = _ask_choice(io, "Run As on %s" % target["label"], ([standard] if ordinary else []) + list(labels),
                         default=now or (standard if ordinary else None),
                         aliases={name.casefold(): label for label, name in labels.items()})
    if choice == standard:
        return dict(HOST_DEFAULT)
    account = labels[choice]
    extra = [name for name in names if management and name != account
             and _ask_yes_no(io, "Also allow %s when the AI client asks for it?" % name, default=bool(
                 present and present != HOST_DEFAULT and name in present["accounts"]))]
    return v24.normalize_ai_execution_binding({"default": account, "accounts": [account, *extra]})


def _valid_scope(value, posix):
    from drlink_control_plane import path_scope_is_canonical
    patterns = v24.parse_ai_paths_field(value) if str(value or "").strip() else []
    if not patterns or not all(path_scope_is_canonical(p) and (p.startswith("/") or not posix) for p in patterns):
        return ("Input is not a valid absolute path scope. Use /srv/** for a directory with everything below it, or "
                "C:/Data/** on Windows (no parent traversal, no other wildcard).")
    return None


def _paths_step(plane, io, target, capabilities, *, ask=False, present=None) -> list:
    """Directories for file access and the start directory of commands."""
    bound = _account_bound(plane, target)
    if not set(capabilities) & (v24.FILE_PERMISSIONS | ({"command-exec"} if bound else set())):
        return []
    if bound:
        if not ask:
            return list(present) if present else list(APPROVED_PATHS)
        approved, only = "All directories approved on each host (recommended)", "Only these directories"
        if _ask_choice(io, "File access", [approved, only], default=approved if (present or APPROVED_PATHS) == APPROVED_PATHS else only) == approved:
            return list(APPROVED_PATHS)
        _emit(io, "A host allows a path only when it is in this list and in the directories approved there.")
    else:
        if present and not ask:
            return list(present)
        _emit(io, "This host does not report approved directories, so the Rule has to name them.")
    raw = _ask_text(io, "Directories, separated by commas", validate=lambda value: _valid_scope(value, bound),
                    default=",".join(present) if present and present != APPROVED_PATHS else None,
                    help_text="/srv/** is /srv and everything below it. /** means every path.")
    return v24.parse_ai_paths_field(raw)


def _slug(text) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def _rule_name(plane, values) -> str:
    target = values["target"]
    where = {TARGET_SERVER: "server", TARGET_ALL: "all-hosts"}.get(target["kind"]) or _slug(
        target["new_group"]["name"] if target["new_group"] else re.sub(r"^(Managed Host|Network) Group ", "", target["label"]))
    what = {"Read Only": "read", "Run Commands": "run", "Run Commands & Manage Files": "manage"}.get(
        _profile_of(values["permission"]["capabilities"]), "custom")
    base = ("%s-%s" % (_slug(values["identity"])[:24].strip("-"), where[:28].strip("-")) or "rule") + "-" + what
    name, number = base, 1
    while plane.conn.execute("SELECT 1 FROM ai_policy_rules WHERE name=? COLLATE NOCASE", (name,)).fetchone():
        number += 1
        name = "%s-%d" % (base, number)
    return name


def _new_rule_name_step(plane, io, present) -> str:
    def valid(value):
        try:
            v24.validate_public_name(value, "Rule name")
        except ControlPlaneError as exc:
            return str(exc)
        if value.casefold() in ("enabled", "disabled", "policy"):
            return "This name is reserved for the policy itself."
        if value != present and plane.conn.execute("SELECT 1 FROM ai_policy_rules WHERE name=? COLLATE NOCASE", (value,)).fetchone():
            return "A Rule %s exists already. Change that one with: sudo drlink set ai-access %s" % (value, value)
        return None
    return _ask_text(io, "Rule name", default=present, validate=valid)


def _job_step(io, present):
    def valid(value):
        if not value or value.lower() == "inherit":
            return None
        return None if value.isascii() and value.isdigit() and 1 <= int(value) <= 86400 else (
            "Enter 1..86400 seconds or 'inherit' to use the global cap.")
    text = _ask_text(io, "Longest background job in seconds, or inherit for the Server's own limit",
                     default=str(present) if present else "inherit", validate=valid)
    return None if text.lower() == "inherit" else int(text)


def execution_words(execution) -> str:
    if execution is None:
        return "-"
    if execution == HOST_DEFAULT:
        return "the ordinary default account approved on each host"
    return execution["default"] + (" (also allowed: %s)" % ", ".join(a for a in execution["accounts"] if a != execution["default"])
                                   if len(execution["accounts"]) > 1 else "")


def path_words(paths, execution) -> str:
    if not paths:
        return "-"
    if paths == APPROVED_PATHS and execution is not None:
        return APPROVED_PATHS_TEXT
    return ", ".join(paths)


def _summary(values) -> dict:
    return {"AI Identity": values["identity"], "Access Target": values["target"]["label"],
            "Permissions": "%s (%s)" % (values["permission"]["label"], ", ".join(
                _WORDS[p] for p in v24.PERMISSIONS if p in values["permission"]["capabilities"])),
            "Run As": execution_words(values["execution"]), "File access": path_words(values["paths"], values["execution"]),
            "Background jobs": "%s seconds at most" % values["job_timeout"] if values["job_timeout"] else "Server's own limit",
            "Enabled": "YES" if values["enabled"] else "NO"}


def _review_lines(plane, values, existing) -> list:
    import drlink_rule_expiry as expiry
    target, capabilities = values["target"], values["permission"]["capabilities"]
    lines = ["Operation       : %s" % ("Change Rule" if existing is not None else "New Rule"), "Rule name       : %s" % values["name"]]
    lines += ["%-16s: %s" % item for item in _summary(values).items()]
    if values["expires"]:
        lines.append("Expires         : %s" % values["expires"])
    elif existing is not None and existing["expires_at"]:
        lines += expiry.detail_lines(existing["expires_at"], pad=True)
    else:
        lines.append("Expires         : never")
    lines += ["", "Applies to:"]
    lines.append({TARGET_SERVER: "  This Server only. Managed Hosts need a Rule of their own.",
                  TARGET_ALL: "  Every current trusted Managed Host and each one enrolled later. Not this Server.",
                  TARGET_HOST: "  This one host only.",
                  TARGET_NETWORK: "  The Managed Hosts in this Network Group, now and later.",
                  TARGET_GROUP: "  Every current member and each host added later. A host that leaves loses it at once."}[target["kind"]])
    if target["kind"] == TARGET_SERVER:
        entries = [server_readiness(plane, execution=values["execution"], capabilities=capabilities)]
    else:
        entries = [host_readiness(plane, name, client, execution=values["execution"], capabilities=capabilities, patterns=values["paths"])
                   for name, client in _target_hosts(plane, target)]
    lines += ["  " + line if line else "" for line in readiness_text(entries).rstrip("\n").split("\n")]
    if "command-exec" in capabilities:
        lines += ["", "Commands have all rights of the OS account. The directories limit file access, not what a command can do."]
    accounts = [] if values["execution"] in (None, HOST_DEFAULT) else values["execution"]["accounts"]
    client = _one_client(plane, target)
    profile = reported_profile(client) if client is not None else None
    if "root" in accounts or profile and any(profile["accounts"].get(a, {}).get("administrative") for a in accounts):
        lines.append("ADMINISTRATOR: this Rule names an account with full rights on the host, which includes Data Relay Link itself.")
    if target["destination"] and values["paths"]:
        lines += v24.macos_link_note(plane, target["destination"], values["paths"]).splitlines()
    return lines


def _edit_step(plane, io, values, existing, before):
    fields = ["AI Identity", "Access Target", "Permissions", "Run As", "File access", "Expiry", "Background job limit", "Enabled"]
    if existing is None:
        fields.append("Rule name")
    field = _ask_choice(io, "Change which value?", fields)
    changed = {}
    if field == "AI Identity":
        known = verified_identities(plane)
        values["identity"] = _ask_choice(io, "AI Identity", known, default=values["identity"])
    elif field == "Access Target":
        if existing is not None and values["execution"] is not None:
            _emit(io, "The accounts of this Rule were reviewed for %s. Another target gets its own Rule: sudo drlink set ai-access" %
                  values["target"]["label"])
            return
        changed["target"] = _target_step(plane, io, values["target"])
    elif field == "Permissions":
        changed["permission"] = _permission_step(plane, io, values["permission"])
    elif field == "Run As":
        values["execution"] = _run_as_step(plane, io, values["target"], values["permission"]["capabilities"], ask=True,
                                           present=values["execution"])
    elif field == "File access":
        values["paths"] = _paths_step(plane, io, values["target"], values["permission"]["capabilities"], ask=True, present=values["paths"])
        if not values["paths"]:
            _emit(io, "These permissions use no directories.")
    elif field == "Expiry":
        values["expires"] = _ask_expires(io, previous=values["expires"])
    elif field == "Background job limit":
        values["job_timeout"] = _job_step(io, values["job_timeout"])
    elif field == "Enabled":
        values["enabled"] = _ask_yes_no(io, "Enabled", default=values["enabled"])
    else:
        values["name"], values["named"] = _new_rule_name_step(plane, io, values["name"]), True
    if changed:
        values.update(changed)
        capabilities = values["permission"]["capabilities"]
        # An account that was chosen for commands is not taken over into a read-only Rule.
        keep = existing is not None and "target" not in changed and before["execution"] is not None and (
            bool(set(capabilities) - READ_ONLY) or not set(before["permission"]["capabilities"]) - READ_ONLY)
        values["execution"] = before["execution"] if keep and set(capabilities) - {"host-info"} else _run_as_step(
            plane, io, values["target"], capabilities)
        values["paths"] = _paths_step(plane, io, values["target"], capabilities,
                                      present=values["paths"] if "target" not in changed else None)
    if existing is None and not values["named"]:
        values["name"] = _rule_name(plane, values)


def _group_tool(plane, *args) -> None:
    from drlink_control_cli import _server_dr_tool_path
    environment = dict(os.environ)
    if plane.root and str(plane.root) != "/":
        environment["FRP_DEPLOY_TEST_ROOT"] = str(plane.root)
    done = subprocess.run([sys.executable, str(_server_dr_tool_path("frp-group-set")), *args], env=environment,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
    if done.returncode:
        raise ControlPlaneError((done.stderr or done.stdout).strip() or "The Managed Host Group was not changed.")


def _create_group(plane, draft) -> str:
    """Make the reviewed group. A part that fails takes the whole group back."""
    _group_tool(plane, "create", draft["name"])
    gid = next(gid for gid, name in v24.list_ai_managed_host_groups(plane).items() if name == draft["name"])
    try:
        for _name, client_id in draft["members"]:
            _group_tool(plane, "add-member", "--yes", client_id, gid)
    except ControlPlaneError:
        _group_tool(plane, "delete", "--yes", gid)
        raise
    return gid


def _stored_values(plane, existing) -> dict:
    owner = plane.conn.execute("SELECT name FROM ai_principals WHERE id=?", (existing["source_identity_id"],)).fetchone()
    capabilities = frozenset(v24._ai_rule_permissions(plane, existing))
    table = "permission_objects" if existing["permission_ref_kind"] == "permission_object" else "permission_groups"
    permission = plane.conn.execute("SELECT name FROM %s WHERE id=?" % table, (existing["permission_ref_id"],)).fetchone()
    name = permission["name"] if permission else "-"
    return {"identity": owner["name"] if owner else "-", "target": _stored_target(plane, existing["name"]),
            "permission": {"label": _profile_of(capabilities) or name, "name": name, "capabilities": capabilities, "new": False},
            "execution": v24.ai_rule_execution(existing), "paths": v24.list_ai_policy_path_scopes(plane, existing["name"]),
            "expires": "", "job_timeout": existing["job_timeout_seconds"], "enabled": bool(existing["enabled"]),
            "name": existing["name"], "named": True}


def _apply(plane, io, values, existing, reviewed) -> None:
    session = WizardSession("ai-access", values["name"], "edit" if existing is not None else "create")
    permission, group = values["permission"], None
    if permission["new"]:
        session.inline.append(DraftObject("permission-object" if permission["label"] == "Custom" else "builtin-permission-profile",
                                          permission["name"], {"permissions": sorted(permission["capabilities"])}))
    if values["target"]["new_group"] is not None:
        group = _create_group(plane, values["target"]["new_group"])
        settle(io)
        values["target"] = _target(TARGET_GROUP, "Managed Host Group %s" % values["target"]["new_group"]["name"],
                                   v24.MANAGED_HOST_GROUP_PREFIX + group, (v24.MANAGED_HOST_GROUP_KIND, group))
    prior = v24.ai_rule_execution(existing) if existing is not None else None

    def write():
        return v24.set_ai_access_rule(
            plane, values["name"], mode=v24.get_access_policy(plane, "ai")["mode"] or "whitelist", source=values["identity"],
            destination=values["target"]["destination"], permission=permission["name"], paths=values["paths"],
            execution=values["execution"], clear_execution=values["execution"] is None and prior is not None,
            job_timeout_seconds=values["job_timeout"], enabled=values["enabled"], oneshot=True, expires=values["expires"] or None)
    try:
        wizard._wizard_mutate(plane, "set ai-access %s" % values["name"], "wizard ai access", session, write,
                              roots=(permission["name"],), io=io, reviewed=reviewed, shown=existing is None)
    except BaseException:
        if group is not None:
            _group_tool(plane, "delete", "--yes", group)
        raise


def run_ai_access_wizard(plane, name=None, *, source_identity=None, io=None) -> int:
    """AI Identity, Access Target, Permissions, Run As, Review, Apply."""
    io = io or wizard._io()
    if name is not None:
        v24.validate_public_name(name, "Rule name")
    try:
        existing = _rule(plane, name) if name is not None else None
        if existing is None:
            _emit(io, "AI Access: what an AI client may do, and where")
            identity = _identity_step(plane, io, source_identity)
            chosen = _existing_rule_step(plane, io, identity) if name is None and source_identity is None else None
            existing = _rule(plane, chosen) if chosen else None
        reviewed = wizard._reviewed(plane, "ai_policy_rules", existing["name"] if existing is not None else name or "")
        if existing is not None:
            values, before = _stored_values(plane, existing), _stored_values(plane, existing)
            _emit(io, "AI Access Rule: %s (change; nothing is stored before Apply)" % existing["name"])
            _heal(plane, io, values)
        else:
            target = _target_step(plane, io)
            permission = _permission_step(plane, io)
            values = {"identity": identity, "target": target, "permission": permission, "expires": "", "job_timeout": None,
                      "enabled": True, "name": name, "named": name is not None}
            values["execution"] = _run_as_step(plane, io, target, permission["capabilities"])
            values["paths"] = _paths_step(plane, io, target, permission["capabilities"])
            values["name"] = name or _rule_name(plane, values)
            reviewed, before = wizard._reviewed(plane, "ai_policy_rules", values["name"]), values
        while True:
            session = WizardSession("ai-access", values["name"], "edit" if existing is not None else "create",
                                    before=_summary(before) if existing is not None else {}, draft=_summary(values))
            action = wizard._review_menu(io, session, _review_lines(plane, values, existing))
            if action == "cancel":
                raise WizardCancelled()
            if action == "apply":
                try:
                    _apply(plane, io, values, existing, reviewed)
                    break
                except ControlPlaneError as exc:
                    if not wizard.is_terminal(io):
                        raise
                    _emit(io, "%s\nNothing was stored. Edit what the error names, or Cancel." % exc)
                    continue
            _edit_step(plane, io, values, existing, before)
            if existing is None:
                reviewed = wizard._reviewed(plane, "ai_policy_rules", values["name"])
    except WizardCancelled:
        sys.stdout.write(wizard._cancel_message())
        return 0
    except _Unfinished:
        return 0
    settle(io)
    sys.stdout.write("AI Access rule set: %s\n" % values["name"])
    sys.stdout.write(show_rule_readiness(plane, _rule(plane, values["name"])))
    sys.stdout.write("\nTry it from the AI client, then see the decision: sudo drlink show ai-access-log identity %s\n" % values["identity"])
    return 0


def _rule(plane, name):
    return plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name=? COLLATE NOCASE", (name,)).fetchone()


def _heal(plane, io, values) -> None:
    """A Rule from before accounts opens nothing on current hosts: propose the approved default in the Review."""
    if values["execution"] is None and set(values["permission"]["capabilities"]) - {"host-info"} and _account_bound(plane, values["target"]):
        values["execution"] = _run_as_step(plane, io, values["target"], values["permission"]["capabilities"])
        _emit(io, "This Rule names no OS account, so current hosts refuse it. The Review proposes: %s." % execution_words(values["execution"]))
        if not values["paths"]:
            values["paths"] = _paths_step(plane, io, values["target"], values["permission"]["capabilities"])

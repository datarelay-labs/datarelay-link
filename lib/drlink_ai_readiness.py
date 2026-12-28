#!/usr/bin/env python3
"""What stands between an AI Access Rule and an operation on a host, one host at a time.

Reads what the Server has: the Rule, the AI Identity, what each Agent reported about its
approval and when it was last heard. It decides nothing and asks nothing: the resolver and
the host judge every call. The CLI, its Wizards and the diagnostics share it, and because
the diagnostics are loaded by services too, it imports nothing of the CLI.
"""
from __future__ import annotations

import json

import drlink_v24 as v24
from drlink_control_db import AGENT_EXECUTION_KEY, AGENT_PLATFORM_KEY

HOST_DEFAULT = {"mode": "host-default"}
READ_ONLY = frozenset({"host-info", "process-read", "file-read"})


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
    # Without any policy yet, storing the first Rule starts it as a whitelist.
    if v24.effective_policy_result(policy["mode"] or "whitelist", policy["enforcement"], True, plane="ai") != "ALLOW":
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
    if obstacle:
        entries = [{**entry, "access": "Denied"} for entry in entries]
    owner = plane.conn.execute("SELECT name FROM ai_principals WHERE id=?", (row["source_identity_id"],)).fetchone()
    runs = "".join("  %s: %s\n" % (e["host"], _last_run(plane, owner["name"] if owner else "", e["host"])) for e in entries)
    return text + ("Not in effect: %s\n" % obstacle if obstacle else "") + readiness_text(entries) + (
        "\nLast real operation of this AI Identity (AI Access Log):\n" + runs if runs else "")


def access_diagnostics(plane) -> tuple:
    """For ``system diagnostics mcp``: (each Rule with its hosts, targets that are ready, all targets)."""
    lines = ["AI Access by Rule and host", "--------------------------"]
    rules = plane.conn.execute("SELECT * FROM ai_policy_rules ORDER BY name COLLATE NOCASE").fetchall()
    ready = total = 0
    for rule in rules:
        entries = rule_readiness(plane, rule)
        total += len(entries)
        ready += 0 if rule_obstacle(plane, rule) else sum(entry["state"] == READY for entry in entries)
        lines.append("Rule %s" % rule["name"])
        lines.extend("  " + line if line else "" for line in show_rule_readiness(plane, rule).strip("\n").split("\n"))
    if not rules:
        lines.append("No Rule: every AI operation is refused. Next on this Server: sudo drlink set ai-access")
    return "\n".join(lines) + "\n", ready, total


def _last_run(plane, identity, host) -> str:
    """The latest operation that was really asked for, as the AI Access Log has it. READY alone proves none."""
    rows = plane.conn.execute(
        "SELECT timestamp, capability, result, execution_state, exit_code, operand_summary FROM ai_activity WHERE principal_name=? COLLATE NOCASE AND endpoint_name=? "
        "COLLATE NOCASE AND capability NOT IN ('list_hosts','get_host','get_server','get_system_info') "
        "ORDER BY id DESC LIMIT 100", (identity, v24.SERVER_SELF_TARGET if host == "this Server" else host)).fetchall()
    row = None
    for candidate in rows:
        capability = str(candidate["capability"] or "")
        operand = str(candidate["operand_summary"] or "")
        followup = (capability == "exec" and operand.startswith(("job_poll", "job_input", "job_stop"))) or capability in (
            "server_job_poll", "server_job_input", "server_job_stop")
        if followup and candidate["execution_state"] in (None, "running"):
            continue
        row = candidate
        break
    if row is None:
        return "none yet"
    result = str(row["result"])
    state, code = row["execution_state"], row["exit_code"]
    detail = result
    if result == "DISPATCHING":
        detail = "started, result not known yet"
    elif state == "rejected":
        detail = "refused by the Managed Host before it started"
    elif state == "finished":
        detail = "%s, finished%s" % ("exec allowed" if result == "ALLOW" else result,
                                      " with exit %s" % code if code is not None else "")
        if code not in (None, 0):
            detail += " (FAILED)"
        elif code == 0:
            detail += " successfully"
        elif row["capability"] != "exec":
            detail = "%s allowed, done" % row["capability"] if result == "ALLOW" else result
    elif state == "running":
        detail = "exec allowed, still running" if result == "ALLOW" else result
    elif state in ("timed_out", "stopped", "output_limit", "unknown"):
        labels = {"timed_out": "stopped at its time limit", "stopped": "stopped",
                  "output_limit": "stopped: too much output", "unknown": "end not confirmed"}
        detail = "%s, %s" % ("exec allowed" if result == "ALLOW" else result, labels[state])
    elif state is None and result == "ALLOW":
        detail = "allowed (result not recorded)"
    return "%s %s %s" % (row["timestamp"], row["capability"], detail)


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

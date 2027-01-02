"""Which Managed Hosts may run AI operations, as far as this Server knows, and why.

An operation runs on a host only with an approval:

* execution accounts approved on this Server for that host (``set managed-host``), or on the host
  itself before the Server managed them, or
* an exception for a host whose Agent is too old for approvals. An administrator
  approves it here for one host, naming the account the Agent runs as, the
  permissions and the number of days. It ends by itself, by a withdrawal, by a
  restore of this Server and with the first approval or update of that Agent.

``review`` reads databases of older releases too: the installer shows it before
it changes anything.
"""
import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from drlink_control_db import (
    AGENT_PLATFORM_KEY,
    EXECUTION_EXCEPTION_MAX_DAYS,
    ControlPlaneError,
    agent_execution_details,
    execution_exception,
    execution_policy_refusal,
    utc_now_iso,
)

# An Agent without approvals runs every operation as itself, and its service is root's.
AGENT_ACCOUNT = "root"
PERMISSIONS = ("host-info", "process-read", "file-read", "file-write", "file-upload", "file-download", "command-exec")
UPDATE_THEN_APPROVE = "on the host: sudo drlink system update product, then on this Server: sudo drlink set managed-host"
APPROVE = "on this Server: sudo drlink set managed-host"


def _columns(conn, table):
    return {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table)}


def _covered_hosts(conn):
    """Ids of the hosts an enabled AI Access Rule names, or None for "every host"."""
    if not (_columns(conn, "access_policies") and _columns(conn, "ai_policy_rules") and _columns(conn, "managed_endpoints")):
        return set()  # a release without AI Access
    policy = conn.execute("SELECT mode,enforcement FROM access_policies WHERE plane='ai'").fetchone()
    if policy is None or str(policy[0]).lower() != "whitelist" or str(policy[1] or "enabled").lower() != "enabled":
        return set()
    objects, groups = set(), []
    for kind, ref in conn.execute("SELECT destination_ref_kind,destination_ref_id FROM ai_policy_rules WHERE enabled=1"):
        if kind == "object":
            objects.add(ref)
        elif kind == "group":
            groups.append(ref)
        elif kind != "server":
            return None  # all trusted hosts, or a Managed Host Group, whose members live outside this database
    seen = set()
    while groups:
        group = groups.pop()
        if group in seen:
            continue
        seen.add(group)
        for kind, ref in conn.execute("SELECT member_kind,member_id FROM object_group_members WHERE group_id=?", (group,)):
            objects.add(ref) if kind == "object" else groups.append(ref)
    return {row[1] for row in conn.execute("SELECT object_id,client_id FROM managed_endpoints") if row[0] in objects}


def review(conn, now=None):
    """One entry for each enrolled host: what lets AI operations run there, or what is missing."""
    now = now or utc_now_iso()
    have = _columns(conn, "clients")
    if not have:
        return []
    covered = _covered_hosts(conn)
    ended = {}
    if _columns(conn, "ai_execution_exceptions"):
        ended = {row[0]: row[1] or row[2] for row in conn.execute(
            "SELECT client_id,withdrawn_at,expires_at FROM ai_execution_exceptions")}
    reports = bool(_columns(conn, "system_meta"))
    platforms = dict(conn.execute("SELECT substr(key,?),value FROM system_meta WHERE key GLOB ?", (
        len(AGENT_PLATFORM_KEY) + 1, AGENT_PLATFORM_KEY + "*"))) if reports else {}
    names = ["id", "label", "last_seen", "agent_heartbeat_at", "ai_executor_platform", "ai_execution_version", "ai_execution_profile_json"]
    query = "SELECT %s FROM clients WHERE trust_status='trusted' AND lower(status) NOT IN " \
            "('retired','removed','deleted') ORDER BY label" % ",".join(n if n in have else "NULL" for n in names)
    hosts = []
    for row in conn.execute(query).fetchall():
        item = dict(zip(names, row))
        host = {"id": item["id"], "host": item["label"] or item["id"], "last_seen": max(filter(None, (item["last_seen"], item["agent_heartbeat_at"])), default=None),
                "named_by_rule": covered is None or item["id"] in covered, "remedy": ""}
        profile = json.loads(item["ai_execution_profile_json"] or "null")
        refusal = None
        if reports:     # not in the database of a release from before these reports
            running = ((agent_execution_details(conn, item["id"]).get("managed") or {}).get("generation")
                       if item["ai_executor_platform"] == "windows" else (profile or {}).get("generation"))
            refusal = execution_policy_refusal(conn, item["id"], running)
        exception = execution_exception(conn, item["id"], now) if ended and not item["ai_execution_version"] else None
        if refusal:
            host.update(state="missing", detail=refusal[0].lower() + refusal[1:], remedy=APPROVE)
        elif profile:
            host.update(state="approved", detail="accounts approved: " + ", ".join(sorted(profile.get("accounts") or {})))
        elif item["ai_execution_version"]:
            host.update(state="missing", detail="no accounts approved", remedy=APPROVE)
        elif platforms.get(item["id"]) == "macos":
            host.update(state="none", detail="AI operations do not run on macOS; its other services are not concerned")
        elif item["ai_executor_platform"] == "windows":
            host.update(state="local", detail="Windows: see AI execution accounts in set managed-host")
        elif exception:
            host.update(state="exception", detail="exception for account %s, %s, until %s" % (
                exception["account"], ", ".join(exception["permissions"]), exception["expires_at"]), remedy=UPDATE_THEN_APPROVE)
        else:
            detail = "the Agent is from before execution approvals"
            if item["id"] in ended:
                detail += "; its exception ended " + ended[item["id"]]
            host.update(state="missing", detail=detail, remedy=UPDATE_THEN_APPROVE)
        hosts.append(host)
    return hosts


def unapproved(hosts):
    return [host for host in hosts if host["state"] == "missing" and host["named_by_rule"]]


def format_review(hosts):
    lines = ["AI execution on Managed Hosts:"]
    for host in hosts:
        lines.append("  %-9s %s: %s%s" % (
            {"approved": "APPROVED", "local": "LOCAL", "exception": "EXCEPTION", "missing": "MISSING", "none": "NONE"}[host["state"]],
            host["host"], host["detail"], "" if host["named_by_rule"] else " (no AI Access Rule names it)"))
        if host["remedy"] and host["named_by_rule"]:
            lines.append("            %s (last seen %s)" % (host["remedy"], host["last_seen"] or "never"))
    if not hosts:
        lines.append("  no Managed Host is enrolled")
    return "\n".join(lines) + "\n"


def find_host(plane, name):
    rows = plane.conn.execute(
        "SELECT * FROM clients WHERE id=? OR id LIKE ? OR label=? COLLATE NOCASE "
        "OR hostname=? COLLATE NOCASE", (name, name + "%", name, name)
    ).fetchall()
    if len(rows) != 1:
        raise ControlPlaneError("%s Managed Host is called %s. No changes were applied." % ("No" if not rows else "More than one", name))
    return rows[0]


def approve(plane, name, *, account, permissions, days, approved_by):
    host = find_host(plane, name)
    if str(host["trust_status"]) != "trusted":
        raise ControlPlaneError("This Managed Host is not trusted. No changes were applied.")
    if host["ai_execution_version"] != 0:
        raise ControlPlaneError("The Agent on this host supports approvals: " + APPROVE + ". No changes were applied.")
    if plane.conn.execute("SELECT 1 FROM system_meta WHERE key=? AND value='macos'", (AGENT_PLATFORM_KEY + host["id"],)).fetchone():
        raise ControlPlaneError("AI operations do not run on macOS. No changes were applied.")
    if host["ai_executor_platform"] == "windows":
        raise ControlPlaneError("A Windows host needs no exception: " + APPROVE + ". No changes were applied.")
    if account != AGENT_ACCOUNT:
        raise ControlPlaneError("The Agent on this host can run operations only as %s. No changes were applied." % AGENT_ACCOUNT)
    chosen = [permission for permission in PERMISSIONS if permission in permissions]
    if not chosen or len(chosen) != len(set(permissions)):
        raise ControlPlaneError("Choose permissions from: " + ", ".join(PERMISSIONS))
    if type(days) is not int or not 1 <= days <= EXECUTION_EXCEPTION_MAX_DAYS:
        raise ControlPlaneError("An exception lasts 1 to %d days." % EXECUTION_EXCEPTION_MAX_DAYS)
    start = utc_now_iso()
    end = (datetime.now(timezone.utc) + timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def write():
        plane.conn.execute(
            "INSERT OR REPLACE INTO ai_execution_exceptions(client_id,account,permissions_json,approved_by,approved_at,"
            "expires_at,withdrawn_at) VALUES (?,?,?,?,?,?,NULL)",
            (host["id"], account, json.dumps(chosen), approved_by, start, end))
        return {"host": host["label"] or host["id"], "expires_at": end}

    return plane._mutate("system execution exception approve %s" % (host["label"] or host["id"]),
                         "approve execution exception: account %s, %s, until %s" % (account, ", ".join(chosen), end), write)


def withdraw(plane, name):
    """End an exception now. Waiting operations never start; returns how many already run, and until when at most."""
    import drlink_transitions
    host = find_host(plane, name)
    if execution_exception(plane.conn, host["id"]) is None:
        raise ControlPlaneError("No exception is in force for this host. No changes were applied.")

    def write():
        now = utc_now_iso()
        plane.conn.execute("UPDATE ai_execution_exceptions SET withdrawn_at=? WHERE client_id=?", (now, host["id"]))
        for row in plane.conn.execute("SELECT id FROM ai_jobs WHERE status='queued' AND client_id=?", (host["id"],)).fetchall():
            drlink_transitions.transition(
                plane.conn, "ai_jobs", row[0], frm="queued", to="expired", owner_id=host["id"],
                updates={"updated_at": now, "result_json": json.dumps({"error": "The execution exception was withdrawn"})})
        running = plane.conn.execute("SELECT COUNT(*),MAX(deadline_at) FROM ai_jobs WHERE status='running' AND client_id=?",
                                     (host["id"],)).fetchone()
        return {"host": host["label"] or host["id"], "running": running[0], "last_deadline": running[1]}

    return plane._mutate("system execution exception withdraw %s" % (host["label"] or host["id"]),
                         "withdraw execution exception", write)


def refused_here(database):
    """Accounts approved on this Server that this release refuses, with the reason."""
    from drlink_mcp_full_control import approved_accounts
    from frp_server_config import ConfigError, load_server_execution_record
    try:
        record = load_server_execution_record(database.resolve().parents[3])
    except (ConfigError, OSError, ValueError) as exc:
        return {"approval record": str(exc)}
    return approved_accounts(record["profile"])[1] if record and record["profile"] else {}


def before_upgrade(database, *, check, ask=None):
    """Show what an upgrade to this release changes for AI execution. False: do not go on.

    Hosts whose Agents know no approvals stop running AI operations with it. That
    needs somebody's decision: an answer here, or the variable below when nobody is there to answer.
    """
    if not Path(database).is_file():
        return True
    conn = sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        hosts = review(conn)
        switched = conn.execute("SELECT 1 FROM system_meta WHERE key='uei_global_cutover'").fetchone()
    finally:
        conn.close()
    if hosts:
        sys.stdout.write(format_review(hosts))
    for name, reason in sorted(refused_here(Path(database)).items()):
        sys.stdout.write("AI execution on this Server:\n  REFUSED   %s: %s\n            after the upgrade, review the account and run: "
                         "sudo drlink system execution configure\n" % (name, reason))
    lost = [] if switched else unapproved(hosts)
    if not lost:
        return True
    sys.stdout.write(
        "This release runs AI operations on a host only with an approval. After the upgrade %d host(s) refuse them (%s) until "
        "accounts are approved there, or until you approve an exception for a host here:\n"
        "  sudo drlink system execution exception approve <HOST>\n"
        "Connections, Remote Services and Agents go on.\n" % (len(lost), ", ".join(host["host"] for host in lost[:20])))
    if check or os.environ.get("DRLINK_ACCEPT_EXECUTION_APPROVALS") == "1":
        return True
    if ask is None:
        if not sys.stdin.isatty():
            sys.stdout.write("Nobody can answer here. To upgrade anyway set DRLINK_ACCEPT_EXECUTION_APPROVALS=1.\n")
            return False
        ask = input
    return ask("Continue with the upgrade? [y/N]: ").strip().lower() in ("y", "yes")


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI execution approvals before a Server upgrade")
    parser.add_argument("--before-upgrade", metavar="DATABASE", required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        return 0 if before_upgrade(args.before_upgrade, check=args.check) else 1
    except (sqlite3.Error, ControlPlaneError, ValueError) as exc:
        sys.stderr.write("ERROR: the execution approvals of this Server cannot be read: %s\n" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

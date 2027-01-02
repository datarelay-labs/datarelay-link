#!/usr/bin/env python3
"""Which OS accounts AI operations may use on each Managed Host, decided on this Server.

Three things stay apart: the AI Identity that signed in, the AI Access Rule that says what it may
do and where, and the OS account of the host that a command then runs as. This module is about the
last one. Nothing is approved until an administrator of this Server approves it here for one host.

A decision is stored with a number that only grows and names the enrollment of the host it was made
for. The Agent fetches it with its signed heartbeat, checks host, enrollment, number and account,
and enforces it there. What runs is compared with the present decision here as well, so a withdrawal
or a change ends the earlier approval at once, also for a host that cannot be reached.
"""
from __future__ import annotations

import json
import posixpath
import re
import secrets
import time

import drlink_v24 as v24
import drlink_v24_wizard as wizard
from drlink_ai_readiness import UNBLOCK_THERE, _platform, host_execution
from drlink_control_db import ControlPlaneError, execution_policy, utc_now_iso
from drlink_v24_wizard import WizardCancelled, WizardSession, _ask_choice, _ask_text, _ask_yes_no, _emit, settle

MENU = "AI execution accounts"
WINDOWS_ACCOUNT = "SYSTEM"


# -- the decision -------------------------------------------------------------
def _posix_directory(path) -> bool:
    return (isinstance(path, str) and path.startswith("/") and not path.startswith("//") and len(path) <= 4096
            and "\x00" not in path and posixpath.normpath(path) == path)


def windows_folder(text):
    """``C:/Data`` for what an operator typed, or None. The Agent then checks that the folder is there."""
    path = str(text).strip().replace("\\", "/")
    if not re.fullmatch(r"[A-Za-z]:(/[^/<>:\"|?*%~\x00-\x1f]+)*/?", path) or len(path) > 240:
        return None
    parts = [part for part in path[3:].split("/") if part]
    if any(part in (".", "..") or part[-1] in ". " for part in parts):
        return None
    return path[0].upper() + ":/" + "/".join(parts)


def checked_policy(policy, managed, *, windows) -> dict:
    """The decision in its stored form. Only accounts that the host itself reported can be chosen."""
    def refuse(reason):
        raise ControlPlaneError(reason + " No changes were applied.")
    accounts = policy.get("accounts")
    if not isinstance(accounts, dict) or not accounts or policy.get("default") not in accounts:
        refuse("Choose at least one account and a default among them.")
    if windows:
        spec = accounts.get(WINDOWS_ACCOUNT)
        if set(accounts) != {WINDOWS_ACCOUNT} or spec.get("administrative") is not True:
            refuse("A Windows host runs AI operations as SYSTEM only, and that needs the approval of an administrator account.")
        roots = [windows_folder(root) for root in spec["roots"]]
        if None in roots or not (roots or spec["commands"] is True):
            refuse("Choose folders such as C:/Data, commands, or both.")
        return {"default": WINDOWS_ACCOUNT, "accounts": {WINDOWS_ACCOUNT: {
            "administrative": True, "roots": sorted(set(roots)), "commands": spec["commands"] is True}}}
    known, stored = {item["name"]: item for item in managed["accounts"]}, {}
    for name, spec in accounts.items():
        if name not in known:
            refuse("%s is no account that this host reported." % name)
        if known[name]["uid"] == 0 and spec["administrative"] is not True:
            refuse("%s is an administrator and needs an approval as one." % name)
        if spec.get("identity", known[name]["identity"]) != known[name]["identity"]:
            refuse("The account %s on the host has changed since the Review. Look at it again." % name)
        roots, cwd = sorted(set(spec["roots"])), spec["cwd"]
        if not roots or len(roots) > 128 or not all(_posix_directory(path) for path in roots + [cwd]):
            refuse("Directories have to be absolute paths, such as /srv/app.")
        if not any(root == "/" or cwd == root or cwd.startswith(root + "/") for root in roots):
            refuse("The start directory %s is outside the approved directories." % cwd)
        stored[name] = {"administrative": spec["administrative"] is True, "roots": roots, "cwd": cwd,
                        "identity": known[name]["identity"]}
    return {"default": policy["default"], "accounts": stored}


def decide(plane, client_id, policy, *, seen) -> dict:
    """Store a decision about one host; ``policy`` None withdraws. ``seen`` is the decision the Review was about."""
    import drlink_transitions
    client = plane.require_client(client_id)
    name = client["label"] or client["id"]

    def write():
        found = host_execution(plane, plane.require_client(client_id))
        managed, before = found["managed"], found["decision"]
        if (before or {}).get("id") != (seen or {}).get("id"):
            raise ControlPlaneError("The decision about this host was changed meanwhile. Look at it again. No changes were applied.")
        if str(client["trust_status"]) != "trusted" or found["state"] == "unsupported":
            raise ControlPlaneError("AI operations do not run on this host. No changes were applied.")
        if managed is None and not (policy is None and before):     # what was approved here can always be withdrawn here
            raise ControlPlaneError("The Agent of this host takes no decision from this Server yet. Update it there first: "
                                    "sudo drlink system update product. No changes were applied.")
        checked = None if policy is None else checked_policy(policy, managed, windows=_platform(plane, client) == "windows")
        serial = max((before or {}).get("serial", 0), ((managed or {}).get("policy") or {}).get("serial", 0)) + 1
        now = utc_now_iso()
        plane.conn.execute(
            "INSERT OR REPLACE INTO ai_execution_policies(client_id,serial,policy_id,enrollment,policy_json,decided_by,decided_at) "
            "VALUES (?,?,?,?,?,?,?)", (client_id, serial, secrets.token_hex(32), (managed or before)["enrollment"],
                                       json.dumps(checked, sort_keys=True) if checked else None, _actor(), now))
        # Grants carry this number: a job that runs under the earlier decision loses its lease.
        plane.conn.execute("UPDATE clients SET ai_execution_epoch=ai_execution_epoch+1 WHERE id=?", (client_id,))
        if checked is None:
            for row in plane.conn.execute("SELECT id FROM ai_jobs WHERE status='queued' AND client_id=?", (client_id,)).fetchall():
                drlink_transitions.transition(
                    plane.conn, "ai_jobs", row[0], frm="queued", to="expired", owner_id=client_id,
                    updates={"updated_at": now, "result_json": json.dumps({"error": "AI execution on this host was withdrawn"})})
        return execution_policy(plane.conn, client_id)

    summary = "withdraw AI execution" if policy is None else "approve AI execution as %s%s" % (
        ", ".join(sorted(policy["accounts"])),
        " (administrator)" if any(spec["administrative"] for spec in policy["accounts"].values()) else "")
    return plane._mutate("set managed-host %s ai-execution" % name, summary, write)


def _actor() -> str:
    from drlink_control_plane import _actor as actor
    return actor()


# -- what a person sees ---------------------------------------------------------
STATES = {
    "unsupported": "Not available: AI commands do not run on macOS hosts in this version",
    "update": "The Agent of this host is too old to take this decision from the Server. On the host: sudo drlink system update product",
    "none": "Not approved. AI commands are refused on this host",
    "local": "Approved on the host itself, before this Server managed it",
    "own": "Decided on the host itself. Update its Agent, then it is decided here: drlink system update product",
    "approved": "Approved here and applied by the Agent",
    "pending": "Approved here; the Agent has not applied it yet",
    "refused": "Approved here, but the host cannot carry it out",
    "changed": "Approved, but the account on the host has changed since; AI commands are refused",
    "withdrawn": "Withdrawn here. AI commands are refused on this host",
    "blocked": "Blocked on the host by its own administrator. To lift that, on the host: " + UNBLOCK_THERE,
    "reenrolled": "Not approved: the host was enrolled again after its approval",
    "unknown": "Not approved: the host holds an approval that this Server has no record of",
}


def _there(text, windows):
    """A command for the host itself: an administrator of Windows has no ``sudo``."""
    return text.replace("sudo drlink", "drlink") if windows else text


def _present_policy(found, windows):
    """What counts on the host now or is on its way there, in the form of a decision."""
    if found["state"] in ("approved", "pending", "refused", "changed", "blocked") and found["decision"]:
        return found["decision"]["policy"]
    if found["state"] in ("local", "changed"):
        if windows:
            scope = (found["managed"] or {}).get("scope") or {"roots": [], "commands": False}
            return {"default": WINDOWS_ACCOUNT, "accounts": {WINDOWS_ACCOUNT: dict(scope, administrative=True)}}
        if found["profile"]:
            return {"default": found["profile"]["default"], "accounts": {
                name: {key: spec[key] for key in ("administrative", "roots", "cwd")} for name, spec in found["profile"]["accounts"].items()}}
    return None


def _account_lines(policy, windows) -> list:
    lines = []
    for name, spec in policy["accounts"].items():
        lines.append("Account      : %s%s%s" % (name, " (default)" if name == policy["default"] and len(policy["accounts"]) > 1 else "",
                                               " \u2014 ADMINISTRATOR" if spec["administrative"] else ""))
        if windows:
            lines.append("  Commands   : %s" % ("any command, as SYSTEM" if spec["commands"] else "no"))
            lines.append("  Folders    : %s" % (", ".join(spec["roots"]) or "none"))
        else:
            lines.append("  Files      : %s and below" % ", ".join(spec["roots"]))
            lines.append("  Starts in  : %s" % spec["cwd"])
    return lines


def status_lines(plane, client) -> list:
    found, windows = host_execution(plane, client), _platform(plane, client) == "windows"
    lines = ["%s: %s" % (MENU, client["label"] or client["id"]),
             "State        : %s%s" % (_there(STATES[found["state"]], windows), ". " + found["reason"] if found["reason"] else "")]
    policy = _present_policy(found, windows)
    if policy:
        lines += _account_lines(policy, windows)
    if found["decision"]:
        lines.append("Decided      : %s by %s" % (found["decision"]["decided_at"], found["decision"]["decided_by"]))
    return lines + ["An AI client also needs an AI Access Rule for this host: sudo drlink set ai-access"]


def short_state(plane, client) -> str:
    """One line for the screen of the host."""
    found = host_execution(plane, client)
    policy = _present_policy(found, _platform(plane, client) == "windows")
    return {"unsupported": "not available on macOS", "update": "the Agent needs an update first", "none": "not approved",
            "local": "approved on the host itself", "own": "decided on the host itself", "approved": "approved", "pending": "approved, not applied yet",
            "refused": "the host cannot carry out the approval", "changed": "refused, the account has changed",
            "withdrawn": "withdrawn", "blocked": "blocked on the host", "reenrolled": "not approved",
            "unknown": "not approved"}[found["state"]] + (
                " (%s)" % ", ".join(policy["accounts"]) if policy and found["state"] in ("local", "approved", "pending") else "")


def _home(item, administrative=False) -> dict:
    home = "/" + posixpath.normpath(item["home"]).lstrip("/")
    return {"administrative": administrative, "roots": [home], "cwd": home}


def _advanced(io, accounts, before) -> dict:
    """Several accounts, an administrator, other directories. Each administrator is confirmed by name."""
    names = {"%s \u2014 UID %d, home %s%s" % (item["name"], item["uid"], item["home"], ", ADMINISTRATOR" if item["uid"] == 0 else ""): item
             for item in accounts}
    chosen = wizard._ask_several(io, "Accounts that AI commands may use", list(names), chosen=[
        label for label, item in names.items() if before and item["name"] in before["accounts"]])
    picked = [names[label] for label in chosen]
    default = picked[0]["name"] if len(picked) == 1 else _ask_choice(
        io, "Default account (used when the AI client names none)", [item["name"] for item in picked],
        default=before["default"] if before and before["default"] in [item["name"] for item in picked] else None)
    settings = {}
    for item in picked:
        old = (before or {"accounts": {}})["accounts"].get(item["name"]) or _home(item)
        administrative = False
        if item["uid"] == 0:
            administrative = _ask_yes_no(io, "Approve %s as an ADMINISTRATOR? Commands then have full rights on the host, "
                                             "Data Relay Link itself included" % item["name"], default=False)
            if not administrative:
                _emit(io, "%s is left out." % item["name"])
                continue

        def directories(raw):
            return None if raw and all(_posix_directory(path.strip()) for path in raw.split(",")) else (
                "Enter absolute directories, separated by commas, such as /home/%s,/srv/app." % item["name"])
        roots = [path.strip() for path in _ask_text(io, "Directories for files, %s (and everything below)" % item["name"],
                                                    default=",".join(old["roots"]), validate=directories).split(",")]

        def start(raw):
            return None if _posix_directory(raw) and any(root == "/" or raw == root or raw.startswith(root + "/") for root in roots) else (
                "Enter an absolute directory inside %s." % ", ".join(roots))
        cwd = _ask_text(io, "Start directory of commands, %s" % item["name"],
                        default=old["cwd"] if start(old["cwd"]) is None else roots[0], validate=start)
        settings[item["name"]] = {"administrative": administrative, "roots": roots, "cwd": cwd}
    if not settings:
        raise ControlPlaneError("No account was approved.")
    return {"default": default if default in settings else next(iter(settings)), "accounts": settings}


def _windows_choice(io, before) -> dict:
    old = before["accounts"][WINDOWS_ACCOUNT] if before else {"roots": [], "commands": False}
    _emit(io, "AI operations on a Windows host run as SYSTEM, the account of the Agent. It is an ADMINISTRATOR: it can read and change everything there.")
    commands = _ask_yes_no(io, "Run commands as SYSTEM?", default=old["commands"])
    raw = _ask_text(io, "Folders for file operations, separated by ; (none: -)", default=";".join(old["roots"]) or "-",
                    validate=lambda text: None if text.strip() == "-" or all(windows_folder(part) for part in text.split(";"))
                    else "Enter folders on a local disk, such as C:/Data;D:/Reports.")
    roots = [] if raw.strip() == "-" else [windows_folder(part) for part in raw.split(";")]
    if not roots and not commands:
        raise ControlPlaneError("Nothing was selected.")
    if not _ask_yes_no(io, "Approve SYSTEM as an ADMINISTRATOR for this?", default=False):
        raise WizardCancelled()
    return {"default": WINDOWS_ACCOUNT, "accounts": {WINDOWS_ACCOUNT: {"administrative": True, "roots": roots, "commands": commands}}}


def _choose(io, title, accounts, before) -> dict:
    people = [item for item in accounts if 1000 <= item["uid"] < 60000]
    labels = {"%s \u2014 home %s" % (item["name"], item["home"]): item for item in people}
    advanced = "Advanced (several accounts, an administrator such as root, other directories)"
    if not accounts:
        raise ControlPlaneError("This host reported no account that can run commands.")
    if not people:
        _emit(io, "This host has no ordinary account with a home of its own.")
    choice = _ask_choice(io, title, list(labels) + [advanced], aliases={item["name"].casefold(): label for label, item in labels.items()})
    if choice == advanced:
        return _advanced(io, accounts, before)
    item = labels[choice]
    return {"default": item["name"], "accounts": {item["name"]: _home(item)}}


def _approve_step(plane, io, client) -> None:
    found, windows = host_execution(plane, client), _platform(plane, client) == "windows"
    managed, name = found["managed"], client["label"] or client["id"]
    before = _present_policy(found, windows)
    policy = None
    while True:
        if policy is None:
            if not windows:
                _emit(io, "Accounts reported by the Agent of %s %s%s" % (name, wizard.os_hostname(client), (
                    ", last heartbeat %s" % client["agent_heartbeat_at"] if client["agent_heartbeat_at"] else "")))
            policy = _windows_choice(io, before) if windows else _choose(
                io, "Which OS account should AI commands run as on %s?" % name, managed["accounts"], before)
        reviewed = checked_policy(policy, managed, windows=windows)
        lines = ["Host         : %s" % name] + _account_lines(policy, windows) + [
            "", "Effect:", "  AI operations that an AI Access Rule allows may run on %s as %s." % (name, " or ".join(policy["accounts"]))]
        lines.append("  Commands have all rights of that account. The directories limit file access, not what a command can do.")
        if found["state"] == "local":
            lines.append("  It replaces the approval that was made on the host itself.")
        if managed["blocked"]:
            lines.append("  The host is blocked by its own administrator. Nothing runs there until that is lifted on the host: " + _there(UNBLOCK_THERE, windows))
        action = wizard._review_menu(io, WizardSession("ai-execution", name, "create"), lines)
        if action == "cancel":
            raise WizardCancelled()
        if action == "edit":
            policy = _windows_choice(io, policy) if windows else _advanced(io, managed["accounts"], policy)
            continue
        break
    settle(io)
    decide(plane, client["id"], reviewed, seen=found["decision"])
    await_agents(plane, io, [client["id"]])


def await_agents(plane, io, client_ids, seconds=75) -> bool:
    """Say what the hosts made of the decision instead of assuming it. True when all of them have applied it."""
    waiting, good = list(client_ids), True
    for client_id in list(waiting):
        client = plane.require_client(client_id)
        if plane.managed_host_connectivity(client) != "connected":
            _emit(io, "Stored. %s is not connected now; its Agent applies the decision when it is back." % (client["label"] or client_id))
            waiting.remove(client_id)
            good = False
    if waiting:
        _emit(io, "Stored. Waiting for the Agent%s, which ask%s the Server every 30 seconds..." % (
            ("s", "") if len(waiting) > 1 else ("", "s")))
    until = time.monotonic() + (seconds if str(plane.root or "/") == "/" else 0)
    while waiting:
        for client_id in list(waiting):
            client = plane.require_client(client_id)
            found, name = host_execution(plane, client), client["label"] or client_id
            if found["state"] == "pending" or found["state"] == "approved" and plane.ai_executor_status(client) != "ready":
                continue
            if found["managed"] is None:
                waiting.remove(client_id)
                _emit(io, "%s: its Agent is of an earlier release and does not hear of it. This Server refuses AI operations there." % name)
                continue
            answer = found["managed"].get("policy") or {}
            if found["state"] == "withdrawn" and answer.get("state") not in ("withdrawn", "blocked"):
                continue
            waiting.remove(client_id)
            _emit(io, {"approved": "%s: applied. AI commands may run there as %s." % (
                name, (found["decision"]["policy"] or {}).get("default") if found["decision"] else "-"),
                "withdrawn": "%s: withdrawn there as well." % name}.get(
                    found["state"], "%s: %s%s" % (name, STATES[found["state"]], ". " + found["reason"] if found["reason"] else "")))
            good = good and found["state"] in ("approved", "withdrawn")
        if not waiting:
            break
        if time.monotonic() >= until:
            for client_id in waiting:
                client = plane.require_client(client_id)
                _emit(io, "%s has not answered yet. Look again: sudo drlink set managed-host %s" % (
                    client["label"] or client_id, plane.host_selector(client_id)))
            return False
        time.sleep(1)
    return good


def _withdraw_step(plane, io, client) -> None:
    found, name = host_execution(plane, client), client["label"] or client["id"]
    if not _ask_yes_no(io, "Withdraw AI execution on %s? AI commands are refused at once and running ones end" % name, default=False):
        raise WizardCancelled()
    settle(io)
    decide(plane, client["id"], None, seen=found["decision"])
    _emit(io, "Withdrawn. This Server refuses AI operations on %s from now on." % name)
    await_agents(plane, io, [client["id"]])


def menu(plane, io, client) -> int:
    """``AI execution accounts`` in ``set managed-host``."""
    from drlink_server_setup import _menu

    def present():
        return plane.require_client(client["id"])

    def entries():
        found = host_execution(plane, present())
        if found["state"] == "unsupported":
            return []
        if found["managed"] is None:
            return ([("Withdraw the approval", lambda io: _withdraw_step(plane, io, present()))]
                    if found["decision"] and found["decision"]["policy"] else [])
        have = found["state"] in ("local", "approved", "pending", "refused", "changed")
        offered = [("Change the approval" if have else "Approve an account", lambda io: _approve_step(plane, io, present()))]
        if have or found["decision"] and found["decision"]["policy"]:
            offered.append(("Withdraw the approval", lambda io: _withdraw_step(plane, io, present())))
        return offered
    return _menu(plane, io, MENU, entries, once=True, lines=lambda: status_lines(plane, present()))


# -- from the AI Access Wizard ----------------------------------------------------
def undecided(plane, hosts) -> list:
    """(name, client) of the hosts that an approval here would make usable."""
    def missing(found):
        return (found["managed"] is not None and not found["managed"]["blocked"]
                and found["state"] in ("none", "withdrawn", "reenrolled", "unknown"))
    return [(name, client) for name, client in hosts if missing(host_execution(plane, client))]


def approve_step(plane, io, hosts) -> None:
    """One question for the hosts of a Rule that have no approval: the same account on each of them."""
    if len(hosts) == 1:
        return _approve_step(plane, io, hosts[0][1])
    linux = [(name, client) for name, client in hosts if _platform(plane, client) != "windows"]
    seen = {name: host_execution(plane, client) for name, client in linux}
    reported = {name: {item["name"]: item for item in found["managed"]["accounts"]} for name, found in seen.items()}
    common = [account for account in next(iter(reported.values()), {}) if all(
        account in found and 1000 <= found[account]["uid"] < 60000 for found in reported.values())]
    if not common:
        raise ControlPlaneError("These hosts share no ordinary account. Approve each one: sudo drlink set managed-host")
    account = _ask_choice(io, "Which OS account should AI commands run as on these hosts?", common)
    reviewed = {name: checked_policy({"default": account, "accounts": {account: _home(reported[name][account])}},
                                     seen[name]["managed"], windows=False) for name, _client in linux}
    lines = ["%-13s: %s" % (name, "%s, home %s" % (account, reported[name][account]["home"])) for name, _client in linux]
    lines += ["", "Effect:", "  AI operations that an AI Access Rule allows may run on these hosts as %s." % account,
              "  Commands have all rights of that account. The directories limit file access, not what a command can do."]
    action = wizard._review_menu(io, WizardSession("ai-execution", account, "create"), lines)
    if action == "edit":
        _emit(io, "For another account or directory on one host: sudo drlink set managed-host")
    if action != "apply":
        raise WizardCancelled()
    settle(io)
    stored = []
    for name, client in linux:
        try:
            decide(plane, client["id"], reviewed[name], seen=seen[name]["decision"])
            stored.append(client["id"])
        except ControlPlaneError as exc:
            _emit(io, "ERROR: %s: %s" % (name, str(exc).removeprefix("ERROR:").strip()))
    if not stored:
        raise ControlPlaneError("None of these hosts was approved.")
    await_agents(plane, io, stored)

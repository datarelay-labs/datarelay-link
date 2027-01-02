#!/usr/bin/env python3
"""AI Access for people: from an AI Identity to a Rule, and which hosts are ready now.

The Wizard only puts together what ``set ai-access`` stores. Who may do what is
decided by the same resolver as before; ``drlink_ai_readiness`` explains its answer for
each host in the words an operator can act on.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

import drlink_v24 as v24
import drlink_v24_wizard as wizard
from drlink_ai_readiness import (
    HOST_DEFAULT, READ_ONLY, _platform, approve_command, host_readiness, is_verified, managed_hosts,
    readiness_text, reported_profile, rule_hosts, rule_obstacle, server_readiness, show_rule_readiness,
    verified_identities)
from drlink_control_db import ControlPlaneError
from drlink_v24_wizard import (
    DraftObject, WizardCancelled, WizardSession, _ask_choice, _ask_expires, _ask_several, _ask_text,
    _ask_yes_no, _emit, settle)

# Label, Permission Object, its permissions, and what it means for the hosts.
PROFILES = (
    ("Read Only", "profile-read-only", READ_ONLY,
     "view host information, processes and files"),
    ("Run Commands", "profile-run-commands", READ_ONLY | {"command-exec"},
     "read and run commands as the approved OS account"),
    ("Full Access", "profile-full-management", frozenset(v24.PERMISSIONS),
     "all available permissions, including file management"),
)
FORMER_LABELS = {"run commands & manage files": "Full Access"}     # typed by scripts of earlier versions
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


_PLATFORM_NAMES = {"linux": "Linux", "windows": "Windows", "macos": "macOS"}
PLATFORM_LIMITS = (
    ("windows", "Windows runs AI commands and file operations only through a Rule of that Individual Managed Host, "
                "not through a group or All Managed Hosts."),
    ("macos", "macOS does not run AI commands or file operations in this version, whatever the Rule says."),
)


def _platform_counts(plane, hosts) -> str:
    counts = [(_PLATFORM_NAMES[p], sum(1 for _name, client in hosts if _platform(plane, client) == p)) for p in ("windows", "macos")]
    return "".join(", %d %s" % (count, name) for name, count in counts if count)


def _host_choice(plane, name, client):
    profile = reported_profile(client)
    platform = _platform(plane, client)
    return "%s %s \u2014 %s, %s, %s" % (name, wizard.os_hostname(client), _PLATFORM_NAMES.get(platform, platform), plane.managed_host_connectivity(client), {
        "windows": "AI operations only through a Rule of this one host", "macos": "no AI commands or file operations"}.get(
            platform, "runs as %s" % profile["default"] if profile else "no account for AI commands approved yet"))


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
    present_platforms = {_platform(plane, client) for _name, client in hosts}
    for platform, limit in PLATFORM_LIMITS:
        if platform in present_platforms:
            _emit(io, "%s: %s" % (", ".join(name for name, client in hosts if _platform(plane, client) == platform), limit))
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
        members = {gid: rule_hosts(plane, v24.MANAGED_HOST_GROUP_KIND, gid) for gid in groups}
        labels = {"%s \u2014 %d host(s) now%s" % (label, len(members[gid]), _platform_counts(plane, members[gid])): gid
                  for gid, label in groups.items()}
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
    custom = "%s \u2014 choose individual permissions or an existing permission set" % CUSTOM
    default = None
    if present:
        profile = _profile_of(present["capabilities"])
        default = next((text for text, item in labels.items() if item[0] == profile), custom)
    choice = _ask_choice(io, "Permissions", list(labels) + [custom], default=default, aliases={
        **{item[0].casefold(): text for text, item in labels.items()}, "custom": custom,
        **{former: text for former, label in FORMER_LABELS.items() for text, item in labels.items() if item[0] == label}})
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


def _server_account(plane, io, capabilities):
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
    account = _ask_choice(io, "Run As on this Server", eligible, default=default) if len(eligible) > 1 else default
    extra = [name for name in eligible if management and name != account
             and _ask_yes_no(io, "Also allow %s when the AI client asks for it?" % name, default=False)]
    return {"default": account, "accounts": sorted({account, *extra})}


def _approval_step(plane, io, target) -> None:
    """Hosts of this target where nothing is approved yet: the approval is one question here, not a visit to each host."""
    import drlink_execution_accounts as accounts

    def approve(io):
        hosts = accounts.undecided(plane, _target_hosts(plane, target))
        if not hosts:
            return
        names = [name for name, _client in hosts]
        _emit(io, "No OS account is approved for AI commands on %s%s yet." % (
            ", ".join(names[:5]), " and %d more" % (len(names) - 5) if len(names) > 5 else ""))
        problem = ""
        try:
            if _ask_yes_no(io, "Approve one now? Without it AI commands stay refused there", default=True):
                accounts.approve_step(plane, io, hosts)
                return
        except WizardCancelled:
            problem = "Cancelled."
        except ControlPlaneError as exc:
            problem = "ERROR: %s" % str(exc).removeprefix("ERROR:").strip()
        if problem:
            _emit(io, problem)
        _emit(io, "Nothing was approved. Later: sudo drlink set managed-host")
    if accounts.undecided(plane, _target_hosts(plane, target)):
        wizard.aside(io, approve)


def _run_as_step(plane, io, target, capabilities, *, ask=False, present=None):
    """The execution binding of the Rule. Without ``ask`` there is a question only when more than one account is approved."""
    if not set(capabilities) - {"host-info"}:
        return None
    if target["kind"] == TARGET_SERVER:
        return v24.normalize_ai_execution_binding(_server_account(plane, io, capabilities))
    _approval_step(plane, io, target)
    if not _account_bound(plane, target):
        if ask:
            _emit(io, "There is no account to choose: a Windows host runs as SYSTEM, and an Agent from before approvals as itself.")
        return None
    client = _one_client(plane, target)
    profile = reported_profile(client) if client is not None else None
    if profile is None:
        if ask:
            _emit(io, "Each host uses the default account approved for it. Nothing else can be chosen for this target.")
        return dict(HOST_DEFAULT)
    management = bool(set(capabilities) - READ_ONLY)
    names = [name for name, spec in profile["accounts"].items() if management or not spec["administrative"]]
    if not names:
        raise ControlPlaneError("%s has approved administrators only. Read Only needs an ordinary account: %s" % (
            target["label"], approve_command(target["label"])))
    ordinary = not profile["accounts"][profile["default"]]["administrative"]
    if ordinary and not ask and len(names) == 1:
        return dict(HOST_DEFAULT)
    standard = "The default approved for the host (now %s; recommended)" % profile["default"]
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
                    help_text="/srv is /srv and everything below it, the same as /srv/**. /** means every path.")
    # The question asks for directories. A stored path that stands for one file stays as it is.
    return [item if item in (present or ()) or item.endswith("**") else
            item.rstrip("/\\") + ("\\**" if "\\" in item else "/**") for item in v24.parse_ai_paths_field(raw)]


def _slug(text) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def _rule_name(plane, values) -> str:
    target = values["target"]
    where = {TARGET_SERVER: "server", TARGET_ALL: "all-hosts"}.get(target["kind"]) or _slug(
        target["new_group"]["name"] if target["new_group"] else re.sub(r"^(Managed Host|Network) Group ", "", target["label"]))
    what = {"Read Only": "read", "Run Commands": "run", "Full Access": "manage"}.get(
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


def _entries(plane, values) -> list:
    target, capabilities = values["target"], values["permission"]["capabilities"]
    if target["kind"] == TARGET_SERVER:
        return [server_readiness(plane, execution=values["execution"], capabilities=capabilities)]
    return [host_readiness(plane, name, client, execution=values["execution"], capabilities=capabilities, patterns=values["paths"])
            for name, client in _target_hosts(plane, target)]


def _all_denied(entries) -> bool:
    return bool(entries) and all(entry["access"] == "Denied" for entry in entries)


def _obstacle(plane, values, existing) -> str:
    """``rule_obstacle`` of the Rule as the Review would store it."""
    owner = plane.conn.execute("SELECT id FROM ai_principals WHERE name=? COLLATE NOCASE", (values["identity"],)).fetchone()
    kept = {} if values["expires"] or existing is None else existing     # a new expiry lies ahead
    return rule_obstacle(plane, {"name": values["name"], "enabled": values["enabled"], "source_identity_id": owner["id"] if owner else "",
                                 "expires_at": kept["expires_at"] if kept else None,
                                 "expiry_lapsed_for": kept["expiry_lapsed_for"] if kept else None})


def _review_lines(plane, values, existing) -> list:
    import drlink_rule_expiry as expiry
    target, capabilities = values["target"], values["permission"]["capabilities"]
    lines = ["Operation       : %s" % ("Change Rule" if existing is not None else "New Rule"), "Rule name       : %s" % values["name"]]
    lines += ["%-16s: %s" % item for item in _summary(values).items()]
    if values["expires"] and values["expires"] != "never":
        lines += ["Expires         : %s" % expiry.format_expiry(values["ends"]), "  " + wizard.EXPIRY_NOTE]
    elif values["expires"] == "never":
        lines.append("Expires         : permanent")
    elif existing is not None and existing["expires_at"]:
        lines += expiry.row_detail_lines(existing, pad=True)
    else:
        lines.append("Expires         : permanent")
    lines += ["", "Applies to:"]
    lines.append({TARGET_SERVER: "  This Server only. Managed Hosts need a Rule of their own.",
                  TARGET_ALL: "  Every current trusted Managed Host and each one enrolled later. Not this Server.",
                  TARGET_HOST: "  This one host only.",
                  TARGET_NETWORK: "  The Managed Hosts in this Network Group, now and later.",
                  TARGET_GROUP: "  Every current member and each host added later. A host that leaves loses it at once."}[target["kind"]])
    entries = _entries(plane, values)
    if _all_denied(entries):
        lines += ["", "No target can run this Rule with its current platform and approvals.",
                  "Apply asks once more before such a Rule is stored.", ""]
    obstacle = _obstacle(plane, values, existing)
    if obstacle:
        lines.append("  Not in effect: " + obstacle)
        entries = [dict(entry, access="Denied") for entry in entries]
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
        values["expires"] = _ask_expires(io, previous=values["expires"], stored=existing["expires_at"] if existing is not None else None,
                                         existing=existing is not None)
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


def _apply(plane, io, values, existing, reviewed, reviewed_definitions=None) -> None:
    if _all_denied(_entries(plane, values)):
        if not _ask_yes_no(io, "Store this Rule while every target is denied?", default=False):
            raise WizardCancelled()
    session = WizardSession("ai-access", values["name"], "edit" if existing is not None else "create")
    permission, group = values["permission"], None
    target = values["target"]
    if permission["new"]:
        session.inline.append(DraftObject("permission-object" if permission["label"] == "Custom" else "builtin-permission-profile",
                                          permission["name"], {"permissions": sorted(permission["capabilities"])}))
    if values["target"]["new_group"] is not None:
        group = _create_group(plane, values["target"]["new_group"])
        settle(io)
        target = _target(TARGET_GROUP, "Managed Host Group %s" % values["target"]["new_group"]["name"],
                         v24.MANAGED_HOST_GROUP_PREFIX + group, (v24.MANAGED_HOST_GROUP_KIND, group))
    prior = v24.ai_rule_execution(existing) if existing is not None else None

    def write():
        return v24.set_ai_access_rule(
            plane, values["name"], mode=v24.get_access_policy(plane, "ai")["mode"] or "whitelist", source=values["identity"],
            destination=target["destination"], permission=permission["name"], paths=values["paths"],
            execution=values["execution"], clear_execution=values["execution"] is None and prior is not None,
            job_timeout_seconds=values["job_timeout"], enabled=values["enabled"], oneshot=True,
            expires=(values["ends"] or "never") if values["expires"] else None)
    try:
        wizard._wizard_mutate(plane, "set ai-access %s" % values["name"], "wizard ai access", session, write,
                              roots=(permission["name"],), io=io, reviewed=reviewed,
                              reviewed_definitions=reviewed_definitions, shown=existing is None)
        values["target"] = target
    except BaseException:
        if group is not None:
            _group_tool(plane, "delete", "--yes", group)
        raise


def run_ai_access_wizard(plane, name=None, *, source_identity=None, io=None) -> int:
    """AI Identity, Access Target, Permissions, Run As, Review, Apply."""
    import drlink_rule_expiry as expiry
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
            values["expires"] = _ask_expires(io)
            values["name"] = name or _rule_name(plane, values)
            reviewed, before = wizard._reviewed(plane, "ai_policy_rules", values["name"]), values
        while True:
            reviewed_definitions = v24.review_definitions(plane, [("permission", values["permission"]["name"])])
            # One moment for the Review, the question and the write, as in the other access Wizards.
            stored_end = existing["expires_at"] if existing is not None else None
            values["ends"] = expiry.parse_expires(values["expires"]) if values["expires"] else stored_end
            present = expiry.format_expiry(stored_end)
            session = WizardSession(
                "ai-access", values["name"], "edit" if existing is not None else "create",
                before={**_summary(before), "Expires": present} if existing is not None else {},
                draft={**_summary(values), "Expires": present if values["ends"] == stored_end else expiry.format_expiry(values["ends"])})
            action = wizard._review_menu(io, session, _review_lines(plane, values, existing))
            if action == "cancel":
                raise WizardCancelled()
            if action == "apply":
                try:
                    _apply(plane, io, values, existing, reviewed, reviewed_definitions)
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

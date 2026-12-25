#!/usr/bin/env python3
"""Interactive Guided Wizards for the v2.4 CLI Reference.

Draft state stays in memory until Apply. Cancel leaves authoritative state unchanged.
Inline Object drafts are part of the same Change Plan as the parent Wizard.
"""
from __future__ import annotations

import contextlib
import getpass
import ipaddress
import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from drlink_control_db import ControlPlaneError, NoOpMutation
from drlink_control_plane import ConcurrencyError, ConfirmationRequired, ControlPlane, oauth_request_failure_error
import drlink_v24 as v24

FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)

# Test hook: ScriptedIO instance or None
_WIZARD_IO: Optional["WizardIO"] = None


def set_wizard_io(io: Optional["WizardIO"]) -> None:
    global _WIZARD_IO
    _WIZARD_IO = io


class WizardCancelled(Exception):
    """User cancelled; no authoritative mutation."""


class WizardIO:
    def write(self, text: str) -> None:
        raise NotImplementedError

    def ask(self, prompt: str = "") -> str:
        raise NotImplementedError

    def ask_secret(self, prompt: str = "") -> str:
        return self.ask(prompt)

class TtyIO(WizardIO):
    def write(self, text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()

    def ask(self, prompt: str = "") -> str:
        while True:
            try:
                value = input(prompt)
                # Python's terminal/readline implementations can either raise
                # UnicodeDecodeError or return surrogate-escaped partial bytes.
                # Never silently replace bytes in a policy field.
                value.encode("utf-8", "strict")
                return value
            except UnicodeError:
                self.write("Invalid UTF-8 input. Please re-enter this value.\n")
            except (EOFError, KeyboardInterrupt) as exc:
                self.write("\nEnd of input. Cancelled.\n" if isinstance(exc, EOFError) else "\n")
                raise WizardCancelled() from exc

    def ask_secret(self, prompt: str = "") -> str:
        try:
            return getpass.getpass(prompt)
        except (EOFError, KeyboardInterrupt) as exc:
            raise WizardCancelled() from exc


class ScriptedIO(WizardIO):
    def __init__(self, answers: list[str], *, out: Optional[list[str]] = None):
        self.answers = list(answers)
        self.out = out if out is not None else []
        self._idx = 0

    def write(self, text: str) -> None:
        self.out.append(text)

    def ask(self, prompt: str = "") -> str:
        if prompt:
            self.out.append(prompt)
        if self._idx >= len(self.answers):
            raise WizardCancelled()
        ans = self.answers[self._idx]
        self._idx += 1
        return ans


def _io() -> WizardIO:
    if _WIZARD_IO is not None:
        return _WIZARD_IO
    env = os.environ.get("DRLINK_WIZARD_ANSWERS")
    if env is not None:
        answers = env.split("\n") if env else []
        return ScriptedIO(answers)
    if sys.stdin.isatty() and sys.stdout.isatty():
        return TtyIO()
    raise ControlPlaneError(
        "ERROR:\nInteractive wizard requires a TTY session.\n\nNo changes were applied."
    )


def wizard_available() -> bool:
    if _WIZARD_IO is not None:
        return True
    if os.environ.get("DRLINK_WIZARD_ANSWERS") is not None:
        return True
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


@dataclass
class DraftObject:
    kind: str
    name: str
    fields: dict = field(default_factory=dict)


@dataclass
class WizardSession:
    resource: str
    name: str
    mode: str  # create | edit
    before: dict = field(default_factory=dict)
    draft: dict = field(default_factory=dict)
    inline: list[DraftObject] = field(default_factory=list)
    policy_mode: Optional[str] = None


def _emit(io: WizardIO, text: str) -> None:
    if not text.endswith("\n"):
        text += "\n"
    io.write(text)


CANCEL_TOKENS = frozenset({"cancel", "c"})
DRLINK_CMD_RE = re.compile(
    r"^(show|set|unset|test|system|create|help|menu|exit|quit)\b",
    re.IGNORECASE,
)


def _is_cancel(raw: str) -> bool:
    return str(raw or "").strip().lower() in CANCEL_TOKENS


def _looks_like_drlink_command(raw: str) -> bool:
    text = str(raw or "").strip()
    if not text:
        return False
    if "\n" in text or "\r" in text:
        # Multi-line paste almost always means the operator intended REPL commands.
        first = text.splitlines()[0].strip()
        return bool(DRLINK_CMD_RE.match(first) or DRLINK_CMD_RE.match(text))
    return bool(DRLINK_CMD_RE.match(text))


def _wizard_help(io: WizardIO, step: str, lines: list[str]) -> None:
    """Context help for the current Wizard step; the caller stays on the step."""
    _emit(io, "")
    _emit(io, "Wizard help")
    _emit(io, "-----------")
    _emit(io, "Current step: %s" % step)
    for line in lines:
        _emit(io, line)
    _emit(io, "  ?   Show this help. You stay on this step.")
    _emit(io, "  0   Cancel the Wizard. No changes are applied (c or cancel also work).")


def _menu_selection_error(io: WizardIO, raw: str, lo: int, hi: int) -> None:
    if _looks_like_drlink_command(raw):
        _emit(
            io,
            "ERROR:\n"
            "This prompt is waiting for a menu selection (%d-%d).\n\n"
            "The entered text looks like a DRLink command.\n\n"
            "Enter 0 to cancel this Wizard,\n"
            "then run the command at the drlink> prompt.\n\n"
            "No changes were applied." % (lo, hi),
        )
        return
    _emit(
        io,
        "ERROR: Invalid selection. Select %d-%d, ? for help, or 0 to cancel. "
        "Stay on this step." % (lo, hi),
    )


def _ask_choice(io: WizardIO, title: str, options: list[str], *, allow_create: list[tuple[str, str]] = None, aliases: Optional[dict[str, str]] = None,
                default: Optional[str] = None) -> str:
    """Return selected option text, or '+create:<kind>' for inline create markers.

    ``default`` is the present value of what is edited; Enter keeps it.
    """
    if default not in options:
        default = None
    while True:
        _emit(io, "")
        _emit(io, title)
        _emit(io, "-" * len(title.split("\n")[0]))
        idx = 1
        mapping: dict[str, str] = {}
        for opt in options:
            _emit(io, "%d) %s" % (idx, opt))
            mapping[str(idx)] = opt
            idx += 1
        for kind, label in allow_create or []:
            token = "+create:%s" % kind
            _emit(io, "%d) %s" % (idx, label))
            mapping[str(idx)] = token
            idx += 1
        _emit(io, "0) Cancel")
        _emit(io, "? Help")
        raw = io.ask("Select [%s]: " % default if default else "Select: ").strip()
        if raw == "?":
            _wizard_help(
                io,
                title.split("\n")[0],
                ["  1-%d  Choose that option and continue." % max(1, idx - 1)]
                + (["  Press Enter alone to keep the present value [%s]." % default] if default else []),
            )
            continue
        if not raw and default:
            return default
        if raw == "0" or _is_cancel(raw):
            raise WizardCancelled()
        if raw in mapping:
            return mapping[raw]
        # Keep stable typed selectors when a friendly display label is used.
        if aliases and raw.lower() in aliases:
            return aliases[raw.lower()]
        # allow typing the option name directly
        for opt in options:
            if raw.lower() == opt.lower():
                return opt
        _menu_selection_error(io, raw, 1, max(1, idx - 1))


def _ask_text(
    io: WizardIO,
    prompt: str,
    *,
    default: Optional[str] = None,
    validate: Callable[[str], Optional[str]] = None,
    help_text: Optional[str] = None,
) -> str:
    while True:
        suffix = " [%s]" % default if default not in (None, "") else ""
        raw = io.ask("%s%s: " % (prompt, suffix)).strip()
        if raw == "?":
            lines = ["  Type a value and press Enter."]
            if help_text:
                lines.append("  %s" % help_text)
            if default not in (None, ""):
                lines.append("  Press Enter alone to keep the shown default [%s]." % default)
            _wizard_help(io, prompt, lines)
            continue
        if _is_cancel(raw):
            raise WizardCancelled()
        if raw == "0" and not (validate and validate("0") is None):
            # `0` cancels unless it is itself a valid value for this field.
            raise WizardCancelled()
        if not raw and default is not None:
            raw = default
        if validate:
            err = validate(raw)
            if err:
                _emit(io, "ERROR: %s" % err)
                continue
        return raw


def _ask_yes_no(io: WizardIO, prompt: str, *, default: Optional[bool] = None) -> bool:
    while True:
        hint = " [Y/n]" if default is True else (" [y/N]" if default is False else "")
        raw = io.ask("%s%s: " % (prompt, hint)).strip().lower()
        if raw == "?":
            lines = ["  Answer y (yes) or n (no) and press Enter."]
            if default is not None:
                lines.append(
                    "  Press Enter alone for the default (%s)." % ("yes" if default else "no")
                )
            _wizard_help(io, prompt, lines)
            continue
        if raw == "0" or _is_cancel(raw):
            raise WizardCancelled()
        if not raw and default is not None:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        _emit(io, "ERROR: Enter y or n. Enter ? for help or 0 to cancel.")


def _validate_network_value(typ: str, value: str) -> Optional[str]:
    if typ == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return "Invalid IP address. Use an address such as 192.0.2.10 or 2001:db8::10."
    elif typ == "cidr":
        try:
            if "/" not in value:
                raise ValueError
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            return "Invalid CIDR. Use a network such as 192.0.2.0/24 or 2001:db8::/48."
    elif typ == "fqdn":
        if not FQDN_RE.match(value):
            return "Invalid FQDN. Use a hostname such as host.example.com (no URL scheme or path)."
    return None


def _reachable_drafts(session: WizardSession, roots) -> list[DraftObject]:
    """Drafts the reviewed result depends on, in creation order (members before groups)."""
    needed: set[str] = set()
    pending = [str(root).casefold() for root in roots]
    while pending:
        name = pending.pop()
        if name in needed:
            continue
        needed.add(name)
        for draft in session.inline:
            if draft.name.casefold() == name:
                pending.extend(str(member).casefold() for member in draft.fields.get("members") or [])
    return [draft for draft in session.inline if draft.name.casefold() in needed]


def _ask_impact(io: WizardIO, apply: Callable[[Optional[str]], Any]) -> Any:
    """Apply, and ask first when existing Rules or services would behave differently afterwards.

    ``apply`` gets the text that was confirmed. What is asked again is never something else.
    """
    confirmed = None
    while True:
        try:
            return apply(confirmed)
        except ConfirmationRequired as exc:
            confirmed = str(exc)
            _emit(io, "")
            _emit(io, confirmed.replace("Continue? [y/N]:", "").rstrip())
            _emit(io, "")
            if not _ask_yes_no(io, "Continue?", default=False):
                raise WizardCancelled() from None


def _apply_inline_then(plane: ControlPlane, session: WizardSession, apply_fn: Callable[[], Any],
                       roots=None) -> Any:
    """Apply inline drafts then the primary mutation in one batch Change Plan.

    With ``roots`` only the drafts the final reviewed selection depends on are applied; a
    draft the operator abandoned in Review/Edit is never committed.
    """
    with plane.batch(isolated=True):
        for draft in (session.inline if roots is None else _reachable_drafts(session, roots)):
            if draft.kind == "network-object":
                v24.set_network_object(
                    plane,
                    draft.name,
                    type=draft.fields.get("type"),
                    value=draft.fields.get("value"),
                    oneshot=True,
                )
            elif draft.kind == "network-group":
                v24.set_network_group(
                    plane, draft.name, members=list(draft.fields.get("members") or []), oneshot=True
                )
            elif draft.kind == "service-object":
                v24.set_service_object(
                    plane,
                    draft.name,
                    type=draft.fields.get("type"),
                    port=int(draft.fields["port"]),
                    oneshot=True,
                )
            elif draft.kind == "service-group":
                v24.set_service_group(
                    plane, draft.name, members=list(draft.fields.get("members") or []), oneshot=True
                )
            elif draft.kind == "builtin-permission-profile":
                expected = set(draft.fields["permissions"])
                if v24.get_permission_object(plane, draft.name):
                    if v24.expand_permissions(plane, draft.name) != expected:
                        raise ControlPlaneError("Built-in profile changed before Apply.")
                elif v24.get_permission_group(plane, draft.name):
                    raise ControlPlaneError("Built-in profile name conflicts with a group.")
                else:
                    v24.set_permission_object(plane, draft.name, permissions=sorted(expected), oneshot=True)
            elif draft.kind in ("permission-object", "permission-group") and (
                    v24.get_permission_object(plane, draft.name) or v24.get_permission_group(plane, draft.name)):
                raise ControlPlaneError("'%s' exists meanwhile; a new permission definition does not replace it. "
                                        "No changes were applied." % draft.name)
            elif draft.kind == "permission-object":
                v24.set_permission_object(
                    plane,
                    draft.name,
                    permissions=list(draft.fields.get("permissions") or []),
                    oneshot=True,
                )
            elif draft.kind == "permission-group":
                v24.set_permission_group(
                    plane, draft.name, members=list(draft.fields.get("members") or []), oneshot=True
                )
        return apply_fn()


def _reviewed(plane: ControlPlane, table: str, name: str) -> tuple:
    """Which version of a stored row the operator sees; its version is None when there is none."""
    where = " AND plane = '%s'" % name[1] if isinstance(name, tuple) else ""
    row = plane.conn.execute("SELECT id, row_version FROM %s WHERE name = ? COLLATE NOCASE%s" % (table, where),
                             (name[0] if isinstance(name, tuple) else name,)).fetchone()
    return table, name, (row["id"], row["row_version"]) if row is not None else None


def _with_drafts(names: list[str], session: WizardSession) -> list[str]:
    return names + [d.name for d in session.inline if d.name not in names]


def _wizard_mutate(plane: ControlPlane, command: str, summary: str, session: WizardSession,
                   apply_fn: Callable[[], Any], roots=None, *, io: WizardIO, reviewed=None) -> Any:
    """One atomic Change Plan for a Wizard Apply; an unchanged Apply writes no revision (F-09).

    The inline drafts and the primary write share one transaction. When no draft is applied
    and the primary write reports that the stored definition is already current, the
    transaction is rolled back with the control plane's own no-op signal, so a re-confirmed
    unchanged Object or Group leaves the revision, audit and runtime untouched.

    ``reviewed`` is what `_reviewed` returned when the Review was prepared: a change that
    somebody else made since then is not overwritten.
    """
    unchanged: dict = {}

    def writer(confirmed):
        if reviewed is not None and _reviewed(plane, *reviewed[:2]) != reviewed:
            raise ConcurrencyError("It was changed while this Wizard was open.\nNo changes were applied.\n"
                                   "Review the current state and try again.")
        plane._reviewed_impacts = impacts = []
        try:
            result = _apply_inline_then(plane, session, apply_fn, roots=roots)
        finally:
            plane._reviewed_impacts = None
        # A batch asks nothing itself. This rolls it back until the operator has seen the effect.
        text = "\n\n".join(dict.fromkeys(plane._format_impact(impact) for impact in impacts))
        if text and text != confirmed:
            raise ConfirmationRequired(text, impacts[0])
        drafts = session.inline if roots is None else _reachable_drafts(session, roots)
        if not drafts and isinstance(result, dict) and result.get("operation") in ("noop", "no_change"):
            unchanged["result"] = result
            raise NoOpMutation("%s already current" % command)
        return result

    try:
        return _ask_impact(io, lambda confirmed: plane._mutate(command, summary, lambda: writer(confirmed)))
    except NoOpMutation:
        if "result" not in unchanged:
            raise
        return unchanged["result"]


def _taken_permission_names(plane, session: WizardSession) -> set[str]:
    taken = {d.name.casefold() for d in session.inline if "permission" in d.kind}
    for table in ("permission_objects", "permission_groups") if plane is not None else ():
        taken.update(str(r["name"]).casefold() for r in plane.conn.execute("SELECT name FROM %s" % table))
    return taken


def _members_of(plane, kind: str, name: str) -> list[str]:
    """Names of the current members of a stored group, for the Review of its replacement."""
    members, column, groups, objects = {
        "network": ("object_group_members", "member_id", "object_groups", "objects"),
        "service": ("service_group_members", "service_object_id", "service_groups", "service_objects"),
        "permission": ("permission_group_members", "permission_object_id", "permission_groups", "permission_objects"),
    }[kind]
    return [str(row[0]) for row in plane.conn.execute(
        "SELECT o.name FROM %s m JOIN %s g ON g.id=m.group_id JOIN %s o ON o.id=m.%s WHERE g.name=? COLLATE NOCASE "
        "ORDER BY o.name" % (members, groups, objects, column), (name,))]


def _show_current(io: WizardIO, label: str, current: list[str]) -> None:
    if current:
        _emit(io, "Current %s: %s" % (label, ", ".join(current)))
        _emit(io, "The list you choose now replaces them.")


def _removed_line(label: str, current: list[str], chosen: list[str]) -> list[str]:
    kept = {name.casefold() for name in chosen}
    gone = [name for name in current if name.casefold() not in kept]
    return ["Removed %s : %s" % (label, ", ".join(gone))] if gone else []


def _taken_names(plane, session: WizardSession, *, network: bool, extra=()) -> set[str]:
    """Names an inline create must not reuse: stored objects/groups and drafts of this Wizard."""
    kinds = ("network-object", "network-group") if network else ("service-object", "service-group")
    taken = {str(n).casefold() for n in extra}
    taken.update(d.name.casefold() for d in session.inline if d.kind in kinds)
    if plane is not None:
        if network:
            taken.update(str(r["name"]).casefold() for r in v24.list_network_objects(plane))
            tables = ("object_groups",)
        else:
            tables = ("service_objects", "service_groups")
        for table in tables:
            taken.update(str(r["name"]).casefold() for r in plane.conn.execute("SELECT name FROM %s" % table))
    return taken


def _new_name_validator(taken: set[str], label: str):
    def validate(name: str) -> Optional[str]:
        if not name:
            return "Name is required."
        try:
            v24.validate_public_name(name, label + " name")
        except ControlPlaneError as exc:
            return str(exc)
        if name.casefold() in taken:
            return (
                "'%s' already exists. Choose it from the %s list instead of creating a "
                "duplicate; an existing definition is never replaced from here." % (name, label)
            )
        return None
    return validate


def _same_network_object(plane: ControlPlane, session: WizardSession, typ: str, value: str) -> Optional[str]:
    def plain(text):
        text = str(text).strip()
        if typ == "fqdn":
            return text.rstrip(".").casefold()
        return ipaddress.ip_address(text) if typ == "ip" else ipaddress.ip_network(text, strict=False)

    for draft in session.inline:
        if draft.kind == "network-object" and draft.fields["type"] == typ and plain(draft.fields["value"]) == plain(value):
            return draft.name
    for row in v24.list_network_objects(plane):
        stored = plane.get_object(row["name"])
        if stored is None or v24.display_network_type(stored["type"]) != typ:
            continue
        values = plane._object_values(stored["id"])
        with contextlib.suppress(ValueError):
            if len(values) == 1 and plain(values[0]) == plain(value):
                return stored["name"]
    return None


def _inline_network_object(io: WizardIO, session: WizardSession, plane=None) -> str:
    name = _ask_text(
        io, "Network Object name",
        validate=_new_name_validator(_taken_names(plane, session, network=True), "Network Object"),
    )
    typ = _ask_choice(io, "Type", ["ip", "cidr", "fqdn"])
    value = _ask_text(
        io,
        "Value",
        validate=lambda v: _validate_network_value(typ, v) or (None if v else "Value is required."),
    )
    same = _same_network_object(plane, session, typ, value) if plane is not None else None
    if same and _ask_yes_no(io, "%s already has this value. Use it instead of a second object?" % same, default=True):
        return same
    session.inline.append(DraftObject("network-object", name, {"type": typ, "value": value}))
    _emit(io, "Draft Network Object '%s' created (not applied yet)." % name)
    return name


def _inline_network_group(io: WizardIO, plane: ControlPlane, session: WizardSession) -> str:
    name = _ask_text(
        io, "Network Group name",
        validate=_new_name_validator(_taken_names(plane, session, network=True), "Network Object"),
    )
    members: list[str] = []
    while True:
        existing = [r["name"] for r in v24.list_network_objects(plane)]
        existing += [d.name for d in session.inline if d.kind == "network-object"]
        choice = _ask_choice(
            io,
            "Add member",
            existing + (["(done)"] if members else []),
            allow_create=[("network-object", "+ Create Network Object")],
        )
        if choice == "(done)":
            break
        if choice.startswith("+create:"):
            members.append(_inline_network_object(io, session, plane))
        else:
            members.append(choice)
        if not _ask_yes_no(io, "Add another member?", default=False):
            break
    if not members:
        raise ControlPlaneError("Network Group requires at least one member")
    session.inline.append(DraftObject("network-group", name, {"members": members}))
    _emit(io, "Draft Network Group '%s' created (not applied yet)." % name)
    return name


SUPPORTED_ACCESS_SERVICE_TYPES = ("tcp", "fixed-tcp")


def _supported_service_object_names(plane) -> list[str]:
    """Service Objects Remote Access, Internet Access and Remote Services accept.

    Only TCP and Fixed TCP qualify. The effective type is the synchronized Server
    definition when one exists (it takes precedence over a local copy on an Agent),
    otherwise the local definition.
    """
    types = {str(r["name"]): str(r["type"] or "").lower()
             for r in plane.conn.execute("SELECT name, type FROM service_objects")}
    for row in plane.conn.execute(
        "SELECT name, payload FROM agent_object_catalog WHERE kind = 'service-object'"
    ):
        try:
            payload = json.loads(row["payload"] or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        for local in [n for n in types if n.casefold() == str(row["name"]).casefold()]:
            del types[local]
        types[str(row["name"])] = str(payload.get("type") or "").lower()
    return sorted(n for n, t in types.items() if t in SUPPORTED_ACCESS_SERVICE_TYPES)


def _supported_service_group_names(plane) -> list[str]:
    """Service Groups whose every member is a supported (TCP / Fixed TCP) Service Object."""
    supported = {n.casefold() for n in _supported_service_object_names(plane)}
    groups = []
    for grp in plane.conn.execute("SELECT id, name FROM service_groups ORDER BY name"):
        members = [
            str(r["name"]).casefold()
            for r in plane.conn.execute(
                "SELECT s.name FROM service_group_members m "
                "JOIN service_objects s ON s.id = m.service_object_id WHERE m.group_id = ?",
                (grp["id"],),
            )
        ]
        if members and all(m in supported for m in members):
            groups.append(str(grp["name"]))
    return groups


def _inline_service_object(
    io: WizardIO,
    session: WizardSession,
    *,
    types: tuple = ("tcp", "udp", "fixed-tcp"),
    existing: tuple = (),
    plane=None,
) -> str:
    taken = _taken_names(plane, session, network=False, extra=existing)
    name = _ask_text(io, "Service Object name", validate=_new_name_validator(taken, "Service Object"))
    typ = _ask_choice(io, "Type", list(types))
    port_s = _ask_text(
        io,
        "Port",
        validate=lambda p: (
            None
            if p.isdigit() and 1 <= int(p) <= 65535
            else "Enter a port between 1 and 65535."
        ),
    )
    fields = {"type": typ, "port": int(port_s)}
    same = next(({"name": d.name} for d in session.inline if d.kind == "service-object" and d.fields == fields), None)
    if same is None and plane is not None:
        same = plane.conn.execute("SELECT name FROM service_objects WHERE type = ? AND port = ? ORDER BY name",
                                  (typ, int(port_s))).fetchone()
    if same and _ask_yes_no(io, "%s is already %s port %s. Use it instead of a second object?" % (
            same["name"], typ, port_s), default=True):
        return same["name"]
    session.inline.append(DraftObject("service-object", name, fields))
    _emit(io, "Draft Service Object '%s' created (not applied yet)." % name)
    return name


def _inline_service_group(io: WizardIO, plane: ControlPlane, session: WizardSession,
                          *, supported_only: bool = False) -> str:
    name = _ask_text(
        io, "Service Group name",
        validate=_new_name_validator(_taken_names(plane, session, network=False), "Service Object"),
    )
    if supported_only:
        # A Group used by Remote/Internet Access may only hold TCP / Fixed TCP members.
        existing = _supported_service_object_names(plane)
        create_types = SUPPORTED_ACCESS_SERVICE_TYPES
    else:
        existing = [r["name"] for r in plane.conn.execute("SELECT name FROM service_objects ORDER BY name")]
        create_types = ("tcp", "udp", "fixed-tcp")
    existing += [d.name for d in session.inline if d.kind == "service-object"]
    members: list[str] = []
    while True:
        choice = _ask_choice(
            io,
            "Add member",
            existing + (["(done)"] if members else []),
            allow_create=[("service-object", "+ Create Service Object")],
        )
        if choice == "(done)":
            break
        if choice.startswith("+create:"):
            members.append(_inline_service_object(io, session, types=create_types, plane=plane))
        else:
            members.append(choice)
        if not _ask_yes_no(io, "Add another member?", default=False):
            break
    session.inline.append(DraftObject("service-group", name, {"members": members}))
    return name


def _inline_permission_object(io: WizardIO, session: WizardSession, plane: ControlPlane) -> str:
    name = _ask_text(io, "Permission Object name",
                     validate=_new_name_validator(_taken_permission_names(plane, session), "Permission"))
    perms = []
    options = sorted(v24.PERMISSIONS)
    while True:
        choice = _ask_choice(io, "Add permission", options + (["(done)"] if perms else []))
        if choice == "(done)":
            break
        perms.append(choice)
        if not _ask_yes_no(io, "Add another permission?", default=False):
            break
    session.inline.append(DraftObject("permission-object", name, {"permissions": perms}))
    return name


def _inline_permission_group(io: WizardIO, plane: ControlPlane, session: WizardSession) -> str:
    name = _ask_text(io, "Permission Group name",
                     validate=_new_name_validator(_taken_permission_names(plane, session), "Permission"))
    existing = [r["name"] for r in plane.conn.execute("SELECT name FROM permission_objects ORDER BY name")]
    existing += [d.name for d in session.inline if d.kind == "permission-object"]
    members: list[str] = []
    while True:
        choice = _ask_choice(
            io,
            "Add member",
            existing + (["(done)"] if members else []),
            allow_create=[("permission-object", "+ Create Permission Object")],
        )
        if choice == "(done)":
            break
        if choice.startswith("+create:"):
            members.append(_inline_permission_object(io, session, plane))
        else:
            members.append(choice)
        if not _ask_yes_no(io, "Add another member?", default=False):
            break
    session.inline.append(DraftObject("permission-group", name, {"members": members}))
    return name


def _review_menu(io: WizardIO, session: WizardSession, lines: list[str], *, offer_web=False,
                 draft: Optional[dict] = None) -> str:
    _emit(io, "")
    _emit(io, "Review")
    _emit(io, "======")
    for line in lines:
        _emit(io, line)
    if session.mode == "edit" and session.before:
        _emit(io, "")
        _emit(io, "Before")
        _emit(io, "------")
        for k, v in session.before.items():
            _emit(io, "%s : %s" % (k, v))
        _emit(io, "")
        _emit(io, "After")
        _emit(io, "-----")
        for k, v in (session.draft if draft is None else draft).items():
            if session.before.get(k) != v:
                _emit(io, "%s : %s" % (k, v))
    _emit(io, "")
    _emit(io, "1) Apply")
    _emit(io, "2) Edit")
    _emit(io, "3) Cancel")
    if offer_web:
        _emit(io, "4) Publish by hostname instead (web)")
    _emit(io, "0) Cancel (same as 3)")
    _emit(io, "? Help")
    while True:
        raw = io.ask("Select: ").strip()
        if raw == "?":
            _wizard_help(
                io,
                "Review",
                [
                    "  1  Apply the change shown above.",
                    "  2  Edit the values again.",
                    "  3  Cancel without applying.",
                ] + (["  4  Review publication by hostname instead of a Port."] if offer_web else []),
            )
            continue
        if offer_web and raw == "4":
            return "web"
        if raw in ("1", "apply"):
            return "apply"
        if raw in ("2", "edit"):
            return "edit"
        if raw in ("3", "0", "cancel", "c"):
            return "cancel"
        if _looks_like_drlink_command(raw):
            _emit(
                io,
                "ERROR:\n"
                "This prompt is waiting for a menu selection (1-3).\n\n"
                "The entered text looks like a DRLink command.\n\n"
                "Enter 0 to cancel this Wizard,\n"
                "then run the command at the drlink> prompt.\n\n"
                "No changes were applied.",
            )
            continue
        _emit(io, "ERROR: Invalid selection. Type %s, ? for help, or 0 to cancel." %
              ("1, 2, 3, 4" if offer_web else "1, 2, 3"))


def _cancel_message() -> str:
    return "No changes were applied.\n"


# ---------------------------------------------------------------------------
# Resource wizards
# ---------------------------------------------------------------------------


def run_network_object_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    existing = plane.get_object(name)
    reviewed = _reviewed(plane, "objects", name)
    session = WizardSession(
        "network-object",
        name,
        "edit" if existing else "create",
        before=(
            {
                "type": v24.display_network_type(existing["type"]),
                "value": (plane._object_values(existing["id"]) or ["-"])[0],
            }
            if existing
            else {}
        ),
        draft={},
    )
    try:
        while True:
            if existing:
                # The type of a stored object never changes; another type needs another object.
                typ = session.before["type"].lower()
                _emit(io, "Type: %s (fixed)" % typ.upper())
            else:
                typ = _ask_choice(io, "Network Object type", ["ip", "cidr", "fqdn"])
            value = _ask_text(
                io,
                "Value",
                default=session.draft.get("value") or session.before.get("value"),
                validate=lambda v: _validate_network_value(typ, v),
            )
            session.draft = {"type": typ, "value": value}
            action = _review_menu(
                io,
                session,
                ["Name : %s" % name, "Type : %s" % typ.upper(), "Value : %s" % value],
            )
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue

            def apply_fn():
                return v24.set_network_object(
                    plane, name, type=typ, value=value, oneshot=True
                )

            result = _wizard_mutate(
                plane,
                "set network-object %s" % name,
                "wizard network object",
                session,
                apply_fn,
                io=io,
                reviewed=reviewed,
            )
            sys.stdout.write("Network Object %s: %s\n" % (result.get("operation", "set"), name))
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_network_group_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    existing = plane.get_object_group(name)
    reviewed = _reviewed(plane, "object_groups", name)
    session = WizardSession("network-group", name, "edit" if existing else "create")
    current = _members_of(plane, "network", name) if existing else []
    try:
        while True:
            _show_current(io, "members", current)
            members: list[str] = []
            available = _with_drafts([r["name"] for r in v24.list_network_objects(plane)], session)
            while True:
                choice = _ask_choice(
                    io,
                    "Members",
                    available + (["(done)"] if members else []),
                    # A Network Group holds Network Objects only (F-07).
                    allow_create=[("network-object", "+ Create Network Object")],
                )
                if choice == "(done)":
                    break
                if choice == "+create:network-object":
                    members.append(_inline_network_object(io, session, plane))
                else:
                    members.append(choice)
                if not _ask_yes_no(io, "Add another member?", default=len(members) == 0):
                    break
            session.draft = {"members": ",".join(members)}
            action = _review_menu(
                io, session, ["Name : %s" % name, "Members : %s" % ", ".join(members)]
                + _removed_line("members", current, members)
            )
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue

            def apply_fn():
                return v24.set_network_group(plane, name, members=members, oneshot=True)

            _wizard_mutate(
                plane,
                "set network-group %s" % name,
                "wizard network group",
                session,
                apply_fn,
                roots=members,
                io=io,
                reviewed=reviewed,
            )
            sys.stdout.write("Network Group set: %s\n" % name)
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_service_object_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    existing = v24.get_service_object(plane, name)
    reviewed = _reviewed(plane, "service_objects", name)
    session = WizardSession(
        "service-object",
        name,
        "edit" if existing else "create",
        before={"type": existing["type"], "port": str(existing["port"])} if existing else {},
    )
    # User-recognizable presets. UDP is intentionally omitted from the normal
    # public Wizard (v2.4 Remote Service is TCP / Fixed TCP only).
    presets = [
        ("SSH", "tcp", 22),
        ("HTTP", "tcp", 80),
        ("HTTPS", "tcp", 443),
        ("RDP", "tcp", 3389),
        ("Custom TCP", "tcp", None),
        ("Fixed TCP", "fixed-tcp", None),
    ]
    try:
        while True:
            _emit(io, "")
            _emit(io, "Service Object type")
            _emit(io, "------------------")
            for i, (label, _typ, port) in enumerate(presets, 1):
                if port is not None:
                    _emit(io, "%d) %s (TCP/%d)" % (i, label, port))
                else:
                    _emit(io, "%d) %s" % (i, label))
            _emit(io, "0) Cancel")
            _emit(io, "? Help")
            _emit(io, "")
            _emit(
                io,
                "Custom TCP uses the normal published-service port pool.\n"
                "Fixed TCP fixes the destination service port; DRLink allocates a stable public port from the Fixed TCP pool.",
            )
            raw = io.ask("Select: ").strip()
            if raw == "?":
                _wizard_help(
                    io,
                    "Service Object type",
                    ["  1-%d  Choose that preset and continue." % len(presets)],
                )
                continue
            if raw == "0" or _is_cancel(raw):
                sys.stdout.write(_cancel_message())
                return 0
            choice = None
            if raw.isdigit() and 1 <= int(raw) <= len(presets):
                choice = presets[int(raw) - 1]
            else:
                for preset in presets:
                    if raw.lower() == preset[0].lower():
                        choice = preset
                        break
            if choice is None:
                _menu_selection_error(io, raw, 1, len(presets))
                continue
            label, typ, default_port = choice
            if default_port is None:
                port_s = _ask_text(
                    io,
                    "Port",
                    default=session.draft.get("port") or session.before.get("port"),
                    validate=lambda p: (
                        None
                        if p.isdigit() and 1 <= int(p) <= 65535
                        else "Enter a port between 1 and 65535."
                    ),
                )
            else:
                port_s = str(default_port)
            session.draft = {"type": typ, "port": port_s, "label": label}
            action = _review_menu(
                io,
                session,
                [
                    "Name : %s" % name,
                    "Type : %s (%s)" % (label, typ),
                    "Port : %s" % port_s,
                ],
            )
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue
            application = label.lower() if label in ("HTTP", "HTTPS") else ("tcp" if typ == "tcp" else None)
            _wizard_mutate(plane, "set service-object %s" % name, "wizard service object", session,
                           lambda: v24.set_service_object(plane, name, type=typ, port=int(port_s),
                                                          application=application, oneshot=True),
                           io=io, reviewed=reviewed)
            sys.stdout.write("Service Object set: %s\n" % name)
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_service_group_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    existing = v24.get_service_group(plane, name)
    reviewed = _reviewed(plane, "service_groups", name)
    session = WizardSession("service-group", name, "edit" if existing else "create")
    current = _members_of(plane, "service", name) if existing else []
    try:
        while True:
            _show_current(io, "members", current)
            members: list[str] = []
            available = _with_drafts(
                [r["name"] for r in plane.conn.execute("SELECT name FROM service_objects ORDER BY name")], session)
            while True:
                choice = _ask_choice(
                    io,
                    "Members",
                    available + (["(done)"] if members else []),
                    allow_create=[("service-object", "+ Create Service Object")],
                )
                if choice == "(done)":
                    break
                if choice.startswith("+create:"):
                    members.append(_inline_service_object(io, session, plane=plane))
                else:
                    members.append(choice)
                if not _ask_yes_no(io, "Add another member?", default=False):
                    break
            session.draft = {"members": ",".join(members)}
            action = _review_menu(io, session, ["Name : %s" % name, "Members : %s" % ", ".join(members)]
                                  + _removed_line("members", current, members))
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue

            def apply_fn():
                return v24.set_service_group(plane, name, members=members, oneshot=True)

            _wizard_mutate(
                plane,
                "set service-group %s" % name,
                "wizard service group",
                session,
                apply_fn,
                roots=members,
                io=io,
                reviewed=reviewed,
            )
            sys.stdout.write("Service Group set: %s\n" % name)
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_permission_object_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    existing = v24.get_permission_object(plane, name)
    session = WizardSession("permission-object", name, "edit" if existing else "create")
    current = sorted(v24.expand_permissions(plane, name)) if existing else []
    reviewed = _reviewed(plane, "permission_objects", name)
    try:
        while True:
            _show_current(io, "permissions", current)
            perms: list[str] = []
            options = sorted(v24.PERMISSIONS)
            while True:
                choice = _ask_choice(io, "Permissions", options + (["(done)"] if perms else []))
                if choice == "(done)":
                    break
                perms.append(choice)
                if not _ask_yes_no(io, "Add another permission?", default=False):
                    break
            session.draft = {"permissions": ",".join(perms)}
            action = _review_menu(io, session, ["Name : %s" % name, "Permissions : %s" % ", ".join(perms)]
                                  + _removed_line("permissions", current, perms))
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue
            _wizard_mutate(plane, "set permission-object %s" % name, "wizard permission object", session,
                           lambda: v24.set_permission_object(plane, name, permissions=perms, oneshot=True),
                           io=io, reviewed=reviewed)
            sys.stdout.write("Permission Object set: %s\n" % name)
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_permission_group_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    existing = v24.get_permission_group(plane, name)
    reviewed = _reviewed(plane, "permission_groups", name)
    session = WizardSession("permission-group", name, "edit" if existing else "create")
    current = _members_of(plane, "permission", name) if existing else []
    try:
        while True:
            _show_current(io, "members", current)
            members: list[str] = []
            available = _with_drafts(
                [r["name"] for r in plane.conn.execute("SELECT name FROM permission_objects ORDER BY name")], session)
            while True:
                choice = _ask_choice(
                    io,
                    "Members",
                    available + (["(done)"] if members else []),
                    allow_create=[("permission-object", "+ Create Permission Object")],
                )
                if choice == "(done)":
                    break
                if choice.startswith("+create:"):
                    members.append(_inline_permission_object(io, session, plane))
                else:
                    members.append(choice)
                if not _ask_yes_no(io, "Add another member?", default=False):
                    break
            action = _review_menu(io, session, ["Name : %s" % name, "Members : %s" % ", ".join(members)]
                                  + _removed_line("members", current, members))
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue

            def apply_fn():
                return v24.set_permission_group(plane, name, members=members, oneshot=True)

            _wizard_mutate(
                plane,
                "set permission-group %s" % name,
                "wizard permission group",
                session,
                apply_fn,
                roots=members,
                io=io,
                reviewed=reviewed,
            )
            sys.stdout.write("Permission Group set: %s\n" % name)
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def _select_network_selector(
    io: WizardIO, plane: ControlPlane, session: WizardSession, title: str, *, internet_dest: bool = False,
    default: Optional[str] = None,
) -> str:
    options = [r["name"] for r in v24.list_network_objects(plane)]
    options += [d.name for d in session.inline if d.kind in ("network-object", "network-group")]
    for g in plane.conn.execute("SELECT name FROM object_groups ORDER BY name"):
        if g["name"] not in options:
            options.append(g["name"])
    while True:
        choice = _ask_choice(
            io,
            title,
            options,
            allow_create=[
                ("network-object", "+ Create Network Object"),
                ("network-group", "+ Create Network Group"),
            ],
            default=default,
        )
        if choice == "+create:network-object":
            return _inline_network_object(io, session, plane)
        if choice == "+create:network-group":
            return _inline_network_group(io, plane, session)
        if internet_dest:
            obj = plane.get_object(choice)
            if obj and obj["type"] == "managed_endpoint":
                _emit(
                    io,
                    "ERROR: Managed Host cannot be used as an Internet Access destination.\n"
                    "Stay on this step.",
                )
                continue
        return choice


def _select_service(io: WizardIO, plane: ControlPlane, session: WizardSession, default: Optional[str] = None) -> str:
    # Only what Apply accepts: TCP / Fixed TCP objects and Groups made of them (never UDP).
    options = _supported_service_object_names(plane)
    options += _supported_service_group_names(plane)
    options += [d.name for d in session.inline if d.kind in ("service-object", "service-group")]
    choice = _ask_choice(
        io,
        "Service",
        options,
        allow_create=[
            ("service-object", "+ Create Service Object"),
            ("service-group", "+ Create Service Group"),
        ],
        default=default,
    )
    if choice == "+create:service-object":
        return _inline_service_object(io, session, types=SUPPORTED_ACCESS_SERVICE_TYPES, plane=plane)
    if choice == "+create:service-group":
        return _inline_service_group(io, plane, session, supported_only=True)
    return choice


def _row_expires(row):
    """expires_at of a stored Rule row, or None (permanent) when absent."""
    try:
        return row["expires_at"] if row is not None else None
    except (IndexError, KeyError):
        return None


def _expiry_review_lines(expires_at, mode, command, *, now=None) -> list[str]:
    """Read-only Expires line plus the admission-only note; never adds a prompt.

    Only a WHITELIST allow Rule can expire, so a BLACKLIST policy shows nothing.
    Omitting expiry in the Wizard preserves the stored value (the same as the CLI).
    """
    if str(mode or "").lower() == "blacklist":
        return []
    import drlink_rule_expiry as rx

    return [
        "Expires     : %s" % rx.format_expiry(expires_at, now=now),
        "  Expiry stops NEW access only; sessions and jobs already admitted are not ended.",
        "  Change it: %s expires 24h | <RFC3339 time with offset> | never" % command,
    ]


def _row_enabled(row):
    """Stored Enabled state of a Rule row, or None when there is no stored Rule."""
    try:
        return bool(row["enabled"]) if row is not None else None
    except (IndexError, KeyError):
        return None


def _enabled_default(session: WizardSession, existing) -> bool:
    """Default for the Enabled question: the drafted value, else the stored one, else YES.

    Pressing Enter must never silently re-enable a disabled Rule or discard a draft the
    operator chose with `no`; only a Rule with no earlier state starts enabled.
    """
    drafted = session.draft.get("Enabled")
    if drafted is not None:
        return drafted == "YES"
    stored = _row_enabled(existing)
    return True if stored is None else stored


def _expiry_applies(mode) -> bool:
    return str(mode or "").lower() != "blacklist"


def _ask_expires(io: WizardIO, *, previous: str = "") -> str:
    """Optional Expires field: Enter keeps the stored value ("" is returned)."""
    import drlink_rule_expiry as rx

    def validate(raw: str) -> Optional[str]:
        if not raw:
            return None
        try:
            rx.parse_expires(raw)
        except ValueError as exc:
            return str(exc)
        return None

    return _ask_text(
        io,
        "Expires (Enter keeps the current value; 24h, an RFC3339 time with offset, or never)",
        default=previous,
        validate=validate,
        help_text="Optional. Expiry stops NEW access only; admitted sessions and jobs are not ended.",
    )


def _expiry_after_choice(stored, choice: str):
    """Expiry the Review shows: the stored one, or the one the operator just chose."""
    if not choice:
        return stored
    import drlink_rule_expiry as rx

    return rx.parse_expires(choice)


def _access_rule_before(plane: ControlPlane, rule, mode) -> dict:
    view = plane._rule_view(rule)
    return {
        "Source": ", ".join(view.get("sources") or []) or "-",
        "Destination": ", ".join(view.get("destinations") or []) or "-",
        "Service": v24._rule_service_public_name(plane, rule["id"]) or "-",
        "Enabled": "YES" if rule["enabled"] else "NO",
        "Mode": (mode or "").upper(),
    }


def run_access_rule_wizard(plane: ControlPlane, family: str, name: str) -> int:
    io = _io()
    plane_key = v24._plane_key(family)
    existing = plane._get_rule(plane_key, name)
    reviewed = _reviewed(plane, "policy_rules", (name, plane_key))
    pol = v24.get_access_policy(plane, plane_key)
    session = WizardSession(
        "%s-access" % plane_key,
        name,
        "edit" if existing else "create",
        before=_access_rule_before(plane, existing, pol["mode"]) if existing else {},
    )
    title = "Remote Access" if plane_key == "remote" else "Internet Access"
    reedit = False
    expires_choice = ""
    try:
        while True:
            if pol["mode"] is None and session.policy_mode is None:
                if plane_key == "internet":
                    mode = "whitelist"
                    session.policy_mode = mode
                else:
                    _emit(io, "No access policy is configured yet. The mode applies to all Rules:\n"
                              "  blacklist  Allow by default. Rules define what to block.\n"
                              "  whitelist  Deny by default. Rules define what to allow.")
                    mode = _ask_choice(io, "Policy Mode", ["blacklist", "whitelist"])
                    session.policy_mode = mode
            else:
                mode = session.policy_mode or pol["mode"]
            present = {**session.before, **session.draft}
            source = _select_network_selector(io, plane, session, "Source", default=present.get("Source"))
            destination = _select_network_selector(
                io, plane, session, "Destination", internet_dest=(plane_key == "internet"),
                default=present.get("Destination"),
            )
            service = _select_service(io, plane, session, default=present.get("Service"))
            enabled = _ask_yes_no(io, "Enabled", default=_enabled_default(session, existing))
            # Expiry is an optional field of the Edit path (UX-06): shown when the Rule already
            # has an expiry or the operator came back through Edit; a plain create is unchanged.
            if _expiry_applies(mode) and (reedit or _row_expires(existing) is not None):
                expires_choice = _ask_expires(io, previous=expires_choice)
            session.draft = {
                "Source": source,
                "Destination": destination,
                "Service": service,
                "Enabled": "YES" if enabled else "NO",
                "Mode": (mode or "").upper(),
            }
            effect = (
                "Matching access will be BLOCKED.\n  All other access remains ALLOWED."
                if (mode or "").lower() == "blacklist"
                else "Matching access will be ALLOWED.\n  All other access remains DENIED."
            )
            action = _review_menu(
                io,
                session,
                [
                    "Name        : %s" % name,
                    "Source      : %s" % source,
                    "Destination : %s" % destination,
                    "Service     : %s" % service,
                    "Enabled     : %s" % ("YES" if enabled else "NO"),
                    "",
                    "Effect:",
                    "  %s" % effect,
                ]
                + _expiry_review_lines(
                    _expiry_after_choice(_row_expires(existing), expires_choice), mode,
                    "set %s-access %s" % (plane_key, name),
                ),
            )
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                reedit = True
                continue

            def apply_fn():
                return v24.set_access_rule(
                    plane,
                    plane_key,
                    name,
                    mode=mode,
                    source=source,
                    destination=destination,
                    service=service,
                    enabled=enabled,
                    oneshot=True,
                    expires=expires_choice or None,
                )

            _wizard_mutate(plane, "set %s %s" % (family, name), "wizard access rule", session, apply_fn,
                           roots=(source, destination, service), io=io, reviewed=reviewed)
            from drlink_v24_cli import _access_rule_activation_result
            return _access_rule_activation_result(plane, family, name)
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


AI_PERMISSION_PROFILES = {
    "Read-only profile": ("profile-read-only", {"host-info", "process-read", "file-read"}),
    "Full management profile": ("profile-full-management", set(v24.PERMISSIONS)),
}


def _draft_permission_set(plane, session, name, seen=frozenset()):
    if name.lower() in seen:
        raise ControlPlaneError("Permission draft contains a cycle.")
    for draft in session.inline:
        if draft.name.lower() != name.lower():
            continue
        if draft.kind in ("permission-object", "builtin-permission-profile"):
            return set(draft.fields["permissions"])
        if draft.kind == "permission-group":
            return set().union(*(_draft_permission_set(plane, session, member, seen | {name.lower()})
                                 for member in draft.fields["members"]))
    return v24.expand_permissions(plane, name)


def _choose_ai_permission_profile(plane, session, choice):
    name, permissions = AI_PERMISSION_PROFILES[choice]
    if v24.get_permission_object(plane, name):
        if v24.expand_permissions(plane, name) != permissions:
            raise ControlPlaneError("Built-in profile conflicts with an existing permission object; choose Custom.")
    elif v24.get_permission_group(plane, name):
        raise ControlPlaneError("Built-in profile conflicts with an existing permission group; choose Custom.")
    session.inline.append(DraftObject("builtin-permission-profile", name, {"permissions": sorted(permissions)}))
    return name


def run_ai_access_wizard(plane: ControlPlane, name: str, *, source_identity=None, io=None) -> int:
    io = io or _io()
    existing = plane.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    reviewed = _reviewed(plane, "ai_policy_rules", name)
    pol = v24.get_access_policy(plane, "ai")
    session = WizardSession("ai-access", name, "edit" if existing else "create")
    _emit(io, "AI Access Rule: %s (%s)" % (name, "Edit existing" if existing else "Create new"))
    _emit(io, "AI Identity authenticates the client; an AI Access Rule grants its destination and permission.")
    _emit(io, "A Rule name is independent of the AI Identity name. Use a distinct Rule name for another destination.")
    previous_destination = None
    previous_execution = None
    if existing:
        from drlink_v24_bundle import _ai_rule_view
        before = _ai_rule_view(plane, existing)
        previous_destination = before["destination"]
        previous_execution = before.get("execution")
        session.before = {
            "Source": before["source"],
            "Destination": before["destination"],
            "Permission": before["permission"],
            "Paths": ", ".join(before["paths"]) or "-",
            "Enabled": "YES" if before["enabled"] else "NO",
            "Async Job cap": str(existing["job_timeout_seconds"] or "inherit") if "job_timeout_seconds" in existing.keys() else "inherit",
        }
        if previous_execution:
            if previous_execution=={"mode":"host-default"}:
                session.before["Execution"]="host-default"
            else:
                session.before["Default account"] = previous_execution["default"]
                session.before["Accounts"] = ", ".join(previous_execution["accounts"])
            _emit(io, "An account-bound Rule retains its reviewed destination. Create a separate Rule for another target.")
        else:
            _emit(io, "Current destination: %s. Selecting another destination REPLACES it; create a new Rule to add another." % before["destination"])
    try:
        while True:
            session.inline.clear()
            if pol["mode"] is None and session.policy_mode is None:
                mode = "whitelist"
                session.policy_mode = mode
            else:
                mode = session.policy_mode or pol["mode"]
            identities = [
                r["name"]
                for r in plane.conn.execute(
                    "SELECT name FROM ai_principals WHERE name != ? AND enabled=1 AND lower(credential_status) IN ('verified','active') ORDER BY name",
                    ("__oauth_unbound__",),
                )
            ]
            source = source_identity or _ask_choice(io, "AI Identity (source)", identities or ["(none — create identity first)"])
            if source_identity is not None:
                source = next((name for name in identities if name.casefold() == source_identity.casefold()), "")
            if source_identity is not None and not source:
                raise ControlPlaneError("Preselected AI Identity is no longer verified.")
            if source.startswith("("):
                raise ControlPlaneError(
                    "ERROR:\nNo verified AI Identity is available.\n\nNo changes were applied."
                )
            # AI dispatch targets an enrolled host, not a routed LAN object.
            # Keep disconnected hosts selectable; connection is not policy.
            # Existing static objects and rules are never deleted or rewritten.
            managed = {row["id"]: row["name"] for row in plane.conn.execute(
                "SELECT o.id, o.name FROM objects o "
                "JOIN managed_endpoints e ON e.object_id=o.id "
                "JOIN clients c ON c.id=e.client_id "
                "WHERE o.type='managed_endpoint' AND o.origin='managed' "
                "AND o.status!='orphaned' ORDER BY o.name"
            )}
            destinations = list(managed.values())
            for group in plane.conn.execute("SELECT id, name FROM object_groups ORDER BY name"):
                try:
                    members = plane._expand_group_members(group["id"], set())
                except ControlPlaneError:
                    continue
                if any(member["id"] in managed for member in members):
                    destinations.append(group["name"])
            destinations = [d for d in destinations if d not in (v24.SERVER_SELF_TARGET, v24.TRUSTED_MANAGED_HOSTS_TARGET)]
            server_label = "This Server (server:self)"
            destinations += [server_label]
            trusted_label = "All trusted Managed Hosts (current and future; excludes Server)"
            group_choices = {v24.MANAGED_HOST_GROUP_PREFIX + gid: "Managed Host Group: %s [%s]" % (label, gid)
                             for gid, label in v24.list_ai_managed_host_groups(plane).items()}
            aliases = {v24.SERVER_SELF_TARGET: server_label, v24.TRUSTED_MANAGED_HOSTS_TARGET: trusted_label, **group_choices}
            destination = _ask_choice(io, "Destination (select existing target or explicit future-host scope)",
                                      destinations + [trusted_label] + sorted(group_choices.values()), aliases=aliases)
            if destination == server_label:
                destination = v24.SERVER_SELF_TARGET
            if destination in group_choices.values():
                destination = next(key for key, label in group_choices.items() if label == destination)
                if not _ask_yes_no(io, "Allow current and future trusted members of this Managed Host Group? Membership changes change access.", default=False):
                    continue
            if destination == trusted_label:
                destination = v24.TRUSTED_MANAGED_HOSTS_TARGET
            if destination == v24.TRUSTED_MANAGED_HOSTS_TARGET:
                if not _ask_yes_no(io, "Include ALL current AND future trusted Managed Hosts in this Rule?", default=False):
                    continue
            if previous_execution and destination!=previous_destination:
                _emit(io,"Create a separate Rule for another target; this account-bound Rule is unchanged.")
                continue
            perms = [r["name"] for r in plane.conn.execute("SELECT name FROM permission_objects ORDER BY name")]
            perms += [r["name"] for r in plane.conn.execute("SELECT name FROM permission_groups ORDER BY name")]
            choice = _ask_choice(
                io,
                "Permission",
                perms + list(AI_PERMISSION_PROFILES),
                allow_create=[
                    ("permission-object", "+ Create Permission Object"),
                    ("permission-group", "+ Create Permission Group"),
                ],
            )
            if choice in AI_PERMISSION_PROFILES:
                permission = _choose_ai_permission_profile(plane, session, choice)
            elif choice == "+create:permission-object":
                permission = _inline_permission_object(io, session, plane)
            elif choice == "+create:permission-group":
                permission = _inline_permission_group(io, plane, session)
            else:
                permission = choice
            # A Rule without file permissions has no path scopes; what an earlier version had is cleared.
            paths: list[str] | None = []
            capabilities = _draft_permission_set(plane, session, permission)
            native = destination == v24.SERVER_SELF_TARGET
            reported=None
            dynamic=(destination==v24.TRUSTED_MANAGED_HOSTS_TARGET or destination.startswith(v24.MANAGED_HOST_GROUP_PREFIX))
            if not native and not dynamic:
                obj=plane.get_object(destination)
                client=plane.client_for_endpoint(obj["id"]) if obj is not None else None
                if (client is not None and client["ai_execution_version"]==1
                        and client["ai_execution_profile_json"] and client["ai_execution_enrollment"]
                        and client["ai_executor_platform"]!="windows"):
                    import json
                    reported=v24.normalize_approved_execution_profile(json.loads(client["ai_execution_profile_json"]))
            if capabilities & v24.FILE_PERMISSIONS or ((native or reported or dynamic) and "command-exec" in capabilities):
                existing_paths = v24.list_ai_policy_path_scopes(plane, name) if existing is not None else []
                default_paths = ",".join(existing_paths) if existing_paths else (
                    "/**" if existing is None and capabilities == set(v24.PERMISSIONS) else None)
                def valid_scope(value):
                    patterns = v24.parse_ai_paths_field(value) if str(value or "").strip() else []
                    from drlink_control_plane import path_scope_is_canonical
                    if not patterns or not all(path_scope_is_canonical(p) and (p.startswith("/") or not native)
                                               for p in patterns):
                        return ("Input is not a valid absolute path scope. Use /** for all files, /home/** or C:/Data/** "
                                "(no parent traversal, no other wildcard).")
                    return None
                examples = "All files: /**; specific directory: /home/**; multiple directories: /home/**,/opt/**"
                _emit(io, examples)
                _emit(io, "Path scopes restrict file operations; OS permissions and execution controls still apply.")
                raw_paths = _ask_text(io, "Path scopes (file access and initial command directory)" if native else
                                      "Path scopes (required for file permissions)",
                                      default=default_paths, validate=valid_scope,
                                      help_text=examples)
                paths = v24.parse_ai_paths_field(raw_paths)
            execution = None
            management = bool(capabilities & {"command-exec", "file-write", "file-upload", "file-download"})
            if not native and (management or capabilities & {"process-read","file-read"}) and (reported or dynamic or previous_execution):
                if dynamic or reported is None:
                    execution={"mode":"host-default"}
                    _emit(io,"Execution: each target's approved nonadministrative default; missing approval denies.")
                else:
                    choice=_ask_choice(io,"Execution binding",["Host default (nonadministrative)","Explicit approved account"])
                    if choice=="Host default (nonadministrative)":
                        execution={"mode":"host-default"}
                    else:
                        accounts=[name for name,spec in reported["accounts"].items()
                            if management or not spec["administrative"]]
                        if not accounts:raise ControlPlaneError("No reported nonadministrative account")
                        selected=_ask_choice(io,"Default execution account",accounts)
                        extra=[account for account in accounts if management and account!=selected and _ask_yes_no(
                            io,"Also allow execution as %s?"%account,default=False)]
                        execution=v24.normalize_ai_execution_binding({"default":selected,"accounts":[selected,*extra]})
                    _emit(io,"Reported account eligibility is not live execution verification.")
            if destination == v24.SERVER_SELF_TARGET and management:
                eligible = plane.native_mcp_local_accounts()
                if not eligible:
                    if not _ask_yes_no(io, "Configure Server execution now? Required for This Server management", default=False):
                        raise WizardCancelled()
                    if _configure_mcp_local_execution(plane, io) != 0:
                        raise ControlPlaneError("Server execution setup failed; no Rule was applied.")
                    eligible = plane.native_mcp_local_accounts()
                    if not eligible:
                        raise ControlPlaneError("Server execution is not verified; no Rule was applied.")
                    _emit(io, "Server execution configured separately; cancelling the Rule does not undo that local configuration.")
                if eligible:
                    default_account = _ask_choice(io, "Default execution account", eligible)
                    extra = []
                    for account in eligible:
                        if account != default_account and _ask_yes_no(
                                io, "Also allow execution as %s?" % account,
                                default=bool(previous_execution and account in previous_execution.get("accounts",[]))):
                            extra.append(account)
                    execution = v24.normalize_ai_execution_binding({
                        "default": default_account, "accounts": [default_account, *extra]})
                    if "root" in execution["accounts"]:
                        _emit(io, "Root grants full OS administrative authority, including modification of Data Relay Link.")
                    if "command-exec" in capabilities:
                        # An explicitly scoped Rule may not include the local
                        # account's default directory. Do not silently widen it.
                        from drlink_control_plane import path_allowed
                        details = {item["account"]:item for item in plane.native_mcp_account_details()}
                        info = details.get(default_account)
                        if info and not path_allowed(info["cwd"], paths or []):
                            _emit(io, "Default cwd %s is outside this Rule. Commands without an explicit approved cwd will be denied." % info["cwd"])
                            if not _ask_yes_no(io, "Keep this intentional explicit-cwd-only Rule?", default=False):
                                continue
            if native and not management and capabilities & {"process-read", "file-read"}:
                if not plane.native_mcp_reader_ready():
                    _emit(io, "Read-only file/process access needs a nonprivileged reader. A root-only profile cannot provide it.")
                    if not _ask_yes_no(io, "Configure Server execution now to select a reader?", default=False):
                        raise WizardCancelled()
                    if _configure_mcp_local_execution(plane, io) != 0 or not plane.native_mcp_reader_ready():
                        raise ControlPlaneError("Nonprivileged reader is not verified; no Rule was applied.")
                reader = plane.native_mcp_reader_account()
                if not reader:
                    raise ControlPlaneError("Nonprivileged reader changed during review; no Rule was applied.")
                # Automatically propose the single verified reader, never retain
                # the old management binding or add a selectable shell account.
                execution = v24.normalize_ai_execution_binding({"default":reader,"accounts":[reader]})
                _emit(io, "Read-only executor: " + reader + " (no command execution)")
            current_job_timeout = (existing["job_timeout_seconds"]
                                   if existing is not None and "job_timeout_seconds" in existing.keys()
                                   else None)
            def valid_job_timeout(value):
                if not value or str(value).strip().lower() == "inherit":
                    return None
                try:
                    seconds = int(value)
                except ValueError:
                    return "Enter 1..86400 seconds or 'inherit' to use the global cap."
                return None if 1 <= seconds <= 86400 else "Enter 1..86400 seconds or 'inherit' to use the global cap."
            timeout_text = _ask_text(
                io, "Async Job timeout cap in seconds (blank %s)" % (
                    "keeps it; inherit uses the global cap" if current_job_timeout is not None else "inherits global cap"),
                default=str(current_job_timeout) if current_job_timeout is not None else "",
                validate=valid_job_timeout,
            )
            job_timeout_seconds = (int(timeout_text) if timeout_text and
                                   timeout_text.strip().lower() != "inherit" else None)
            if "command-exec" in capabilities:
                _emit(io, "Command execution uses the target OS account and is not a filesystem sandbox. Review the target execution controls.")
            enabled = _ask_yes_no(io, "Enabled", default=_enabled_default(session, existing))
            session.draft = {
                "Source": source,
                "Destination": destination,
                "Permission": permission,
                "Paths": ", ".join(paths) if paths else "-",
                "Enabled": "YES" if enabled else "NO",
                "Async Job cap": str(job_timeout_seconds) if job_timeout_seconds is not None else "inherit",
            }
            review_lines = [
                "Name        : %s" % name,
                "Source      : %s" % source,
                "Destination : %s" % destination,
                "Host scope  : %s" % ("ALL current and future trusted Managed Hosts; excludes server:self" if destination == v24.TRUSTED_MANAGED_HOSTS_TARGET else "Current and future trusted group members" if destination.startswith(v24.MANAGED_HOST_GROUP_PREFIX) else "Selected destination only"),
                "Permission  : %s" % permission,
                "Capabilities: %s" % ", ".join(sorted(capabilities)),
                "Paths       : %s" % (", ".join(paths) if paths else "-"),
                *v24.macos_link_note(plane, destination, paths).splitlines(),
                "Enabled     : %s" % ("YES" if enabled else "NO"),
                "Async Job cap: %s" % ("%s seconds" % job_timeout_seconds if job_timeout_seconds is not None else "inherit global cap"),
            ]
            # An execution account that the new permission does not need is not kept unseen.
            clear_execution = execution is None and bool(previous_execution)
            if clear_execution:
                review_lines.append("Accounts    : - (removed; this Permission runs no command)")
            if execution is not None:
                if execution=={"mode":"host-default"}:
                    session.draft["Execution"]="host-default"
                    review_lines.append("Execution: approved nonadministrative host default; no alternate account")
                else:
                    session.draft["Default account"] = execution["default"]
                    session.draft["Accounts"] = ", ".join(execution["accounts"])
                    review_lines.extend(["Default account: " + execution["default"],
                                         "Accounts: " + ", ".join(execution["accounts"])])
            review_lines.insert(0, "Operation   : %s Rule" % ("UPDATE existing" if existing is not None else "CREATE new"))
            if previous_destination is not None and previous_destination != destination:
                review_lines.insert(4, "Replace destination: %s -> %s (this Rule only)" % (previous_destination, destination))
            review_lines.extend(
                _expiry_review_lines(
                    _row_expires(existing),
                    v24.get_access_policy(plane, "ai").get("mode"),
                    "set ai-access %s" % name,
                )
            )
            action = _review_menu(
                io,
                session,
                review_lines,
            )
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue

            def apply_fn():
                return v24.set_ai_access_rule(
                    plane,
                    name,
                    mode=mode,
                    source=source,
                    destination=destination,
                    permission=permission,
                    paths=paths,
                    execution=execution,
                    clear_execution=clear_execution,
                    job_timeout_seconds=job_timeout_seconds,
                    enabled=enabled,
                    oneshot=True,
                )

            _wizard_mutate(plane, "set ai-access %s" % name, "wizard ai access", session, apply_fn,
                           roots=(permission,), io=io, reviewed=reviewed)
            sys.stdout.write("AI Access rule set: %s\n" % name)
            return 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def _cloud_mcp_ready(view):
    import drlink_mcp_tls as tls
    return (view.get("frontend_available") and view.get("cloud_compatible")
            and view.get("certificate") in (tls.STATUS_VALID, tls.STATUS_RENEWAL_DUE)
            and str(view.get("url", "")).startswith("https://"))


def _external_ai_connection(plane, name, io, provider):
    """The actual remote client initiates OAuth; no CLI-created verifier or code."""
    import drlink_mcp_tls as tls
    from drlink_control_cli import _guide_mcp_server, _ai_identity_action
    from drlink_control_plane import OAUTH_UNBOUND_PRINCIPAL
    try:
        tls.require_public_frontend(plane.root)
        view = tls.status_view(plane, plane.root)
        if not _cloud_mcp_ready(view):
            if not _ask_yes_no(io, "Public MCP TLS is not ready. Configure MCP Server now?", default=False):
                raise WizardCancelled()
            if _guided_mcp_configuration(plane, io) != 0:
                return 1
            view = tls.status_view(plane, plane.root)
            if not _cloud_mcp_ready(view):
                _emit(io, "MCP Server is not ready. No AI Identity was authorized.")
                return 1
    except tls.McpTlsError as exc:
        raise ControlPlaneError(str(exc)) from exc
    resource = view["url"]
    _emit(io, "MCP endpoint: %s" % resource)
    _emit(io, "In %s, add this remote MCP endpoint and start OAuth." % provider)
    _emit(io, "Copy the Pending request ID (oap_...) shown in the browser and paste it at the CLI prompt below. Approve the reviewed request here, then select Retry in the browser.")
    _emit(io, "The server cannot authenticate the client's display name. Check the browser request, redirect and resource before approval.")
    pending = _ask_text(io, "Pending request ID", validate=lambda value: None if re.fullmatch(r"oap_[A-Za-z0-9_-]+", value) else "Enter the exact pending request ID from the browser.")
    row = plane.conn.execute(
        "SELECT r.*, p.name AS identity_name FROM ai_oauth_pending r JOIN ai_principals p ON p.id=r.principal_id WHERE r.id=?",
        (pending,)).fetchone()
    if row is None:
        reason = "not_found"
    elif row["consumed_at"]:
        reason = "completed"
    elif row["status"] == "denied":
        reason = "denied"
    elif row["status"] == "approved":
        reason = "already_approved"
    elif row["status"] != "pending":
        reason = "not_pending"
    elif plane._oauth_pending_expired(row):
        reason = "expired"
    elif row["resource"] != resource:
        reason = "wrong_endpoint"
    elif plane.is_legacy_oauth_binding(row["client_id"], row["identity_name"]):
        reason = "legacy"
    elif row["identity_name"].lower() not in (name.lower(), OAUTH_UNBOUND_PRINCIPAL):
        reason = "wrong_identity"
    else:
        reason = None
    if reason:
        raise oauth_request_failure_error(
            reason, pending, name, action="approve",
            bound_identity=(row["identity_name"] if reason == "wrong_identity" else None))
    # repr prevents control characters in externally supplied metadata from
    # rewriting the terminal review. Never display codes, verifiers or tokens.
    for label, value in (("AI Identity", name), ("Request ID", pending),
                         ("OAuth client ID", row["client_id"]), ("Redirect", row["redirect_uri"]),
                         ("Resource", row["resource"]), ("Requested scope", row["scope"]),
                         ("Expires", row["expires_at"])):
        _emit(io, "%s: %r" % (label, value))
    decision = _ask_choice(io, "Review OAuth request", ["Approve", "Deny"])
    if decision == "Deny":
        return _ai_identity_action(plane, name, ["deny", pending])
    _ai_identity_action(plane, name, ["approve", pending])
    _emit(io, "Approval saved. Return to the waiting browser, select Retry and finish the OAuth connection.")
    _emit(io, "Authentication alone does not grant access. Leaving now does not undo the saved approval.")
    while True:
        try:
            choice = _ask_choice(io, "Browser connection", ["Check verification", "Finish later"])
        except WizardCancelled:
            choice = "Finish later"
        if choice == "Finish later":
            _emit(io, "Approval saved; connection verification not confirmed. Check show ai-identity %s." % name)
            return 0
        identity = plane.get_principal(name)
        if identity is not None and identity["enabled"] and str(identity["credential_status"]).lower() in ("verified", "active"):
            proof = plane.conn.execute(
                "SELECT 1 FROM ai_oauth_codes c JOIN ai_oauth_tokens t "
                "ON t.principal_id=c.principal_id AND t.client_id=c.client_id AND t.resource=c.resource "
                "WHERE c.principal_id=? AND c.client_id=? AND c.resource=? AND c.redirect_uri=? "
                "AND c.code_challenge=? AND c.created_at>=? AND c.used_at IS NOT NULL "
                "AND t.kind='access' AND t.revoked_at IS NULL AND t.created_at>=c.used_at "
                "AND t.expires_at>? LIMIT 1",
                (identity["id"], row["client_id"], resource, row["redirect_uri"],
                 row["code_challenge"], row["created_at"], v24.utc_now_iso())).fetchone()
            if proof is not None:
                _emit(io, "AI Identity verified: %s (OAuth exchange confirmed)" % name)
                try:
                    if _ask_yes_no(io, "Create a separate AI Access Rule now?", default=False):
                        rule = _ask_text(io, "AI Access Rule name", validate=lambda x: None if x else "Name is required.")
                        return run_ai_access_wizard(plane, rule, source_identity=name, io=io)
                except WizardCancelled:
                    _emit(io, "Identity verified. No new access rule was applied.")
                return 0
        _emit(io, "OAuth exchange not verified yet. Finish in the browser and check again.")


def _local_execution_store(role):
    """(load, persist, error) of the installed role; an Agent ships no Server modules."""
    if role=="server":
        from frp_server_config import load_server_execution_record,persist_server_execution_approval,ConfigError
        return load_server_execution_record,persist_server_execution_approval,ConfigError
    if role=="agent":
        from drlink_v24_runtime import load_agent_execution_record,persist_approved_agent_execution
        from drlink_mcp_full_control import approve_execution_profile
        def persist(root,*,expected_generation,default,accounts,reviewed_profile):
            profile=None if accounts is None else approve_execution_profile(default,accounts)
            if profile is not None and (profile["accounts"]!=reviewed_profile["accounts"]
                    or profile["default"]!=reviewed_profile["default"]):
                raise ControlPlaneError("Local identity changed after review. No changes were applied.")
            persist_approved_agent_execution(root,profile,expected_generation=expected_generation)
        return load_agent_execution_record,persist,ControlPlaneError
    raise ControlPlaneError("Local execution setup requires one installed Server or Agent role")


def _local_execution_record(plane):
    role=v24.detect_cli_role(plane.root)
    load,_persist,error=_local_execution_store(role)
    try:
        return role,load(plane.root)
    except (error,OSError,ValueError) as exc:
        raise ControlPlaneError("Protected local execution approval unavailable") from exc


def _emit_execution_account_roles(io):
    """Keep the three different accounts distinct on every execution screen."""
    _emit(io,"Installer account: ran the installer; it only installs and never grants execution.")
    _emit(io,"Host-approved accounts: chosen on this host by its administrator; the only accounts it can launch.")
    _emit(io,"AI Access allowed accounts: chosen per AI Identity in its Rule; a job needs an account in both lists.")
    _emit(io,"Default is a normal account; root only when both lists name it, in a separate job. DRLink never escalates or retries as another account.")


def _local_execution_review(plane,io,action):
    """Shared reviewed local workflow. The public caller owns the TTY/root gate."""
    from drlink_mcp_full_control import approve_execution_profile,approved_accounts,FullControlDenied
    role,current=_local_execution_record(plane)
    _load,persist,store_error=_local_execution_store(role)
    generation=current["generation"] if current else None
    old=current["profile"] if current else None
    _emit(io,"Local execution identity — "+v24.role_label(role))
    _emit_execution_account_roles(io)
    refused=approved_accounts(old)[1] if old else {}
    _emit(io,"Current approval: "+("approved, but refused now" if refused else "approved" if old else
        "withdrawn" if current else "not configured"))
    if old:
        _emit(io,"Default: "+old["default"]+"; Accounts: "+", ".join(old["accounts"]))
        for name,spec in old["accounts"].items():
            _emit(io,"%s: roots %s; initial directory %s"%(name,":".join(spec["roots"]),spec["cwd"]))
        for name,reason in refused.items():
            _emit(io,"REFUSED "+name+": "+reason+". Review the account, then: system execution configure")
    if action=="status":
        _emit(io,"Stored approval only; live OS execution: NOT TESTED")
        return 0
    if action=="withdraw":
        if not _ask_yes_no(io,"Withdraw local execution approval? Running jobs will be revoked",default=False):
            raise WizardCancelled()
        selected=None;settings=None
    else:
        _emit(io,"Choose existing OS accounts explicitly. No AI Access Rule or OS permission is created.")
        _emit(io,"Command execution is not a filesystem sandbox.")
        import pwd
        def valid_names(raw):
            names=raw.split(",")
            if not names or any(not name or name!=name.strip() for name in names) or len(set(names))!=len(names):
                return "Enter unique existing OS account names separated by commas."
            try:
                for name in names:pwd.getpwnam(name)
            except KeyError:return "Account does not exist."
            return None
        before=old["accounts"] if old else {}
        names=_ask_text(io,"Approved existing OS accounts (comma separated)",validate=valid_names,
            default=",".join(before) or None).split(",")
        selected=_ask_choice(io,"Default execution account",names)
        settings={}
        for name in names:
            user=pwd.getpwnam(name)
            admin=_ask_yes_no(io,"Explicitly approve administrative execution as "+name+"?",default=False)
            if user.pw_uid==0 and not admin:
                raise ControlPlaneError("UID 0 requires explicit administrative approval. No changes were applied.")
            def valid_roots(raw):
                return None if raw and all(Path(path).is_absolute() and Path(path).is_dir() for path in raw.split(":")) else "Enter existing absolute directories."
            spec=before.get(name)
            roots=_ask_text(io,"Approved roots for "+name+" (colon separated)",validate=valid_roots,
                default=":".join(spec["roots"]) if spec else None).split(":")
            cwd=_ask_text(io,"Default initial directory for "+name,default=spec["cwd"] if spec else None,
                validate=lambda raw:None if raw and Path(raw).is_absolute() and Path(raw).is_dir() else "Enter an existing absolute directory.")
            settings[name]={"administrative":admin,"roots":roots,"cwd":cwd}
        try:review=approve_execution_profile(selected,settings)
        except FullControlDenied as exc:raise ControlPlaneError(str(exc)) from exc
        _emit(io,"Review approved default: "+selected)
        for name,spec in review["accounts"].items():
            _emit(io,"%s (UID %s; administrative=%s) roots=%s cwd=%s"%(name,spec["identity"]["uid"],
                spec["administrative"],", ".join(spec["roots"]),spec["cwd"]))
        if not _ask_yes_no(io,"Apply this local execution approval?",default=False):
            raise WizardCancelled()
    try:
        persist(plane.root,expected_generation=generation,default=selected,accounts=settings,
            reviewed_profile=None if settings is None else review)
    except (store_error,FullControlDenied,OSError,ValueError) as exc:
        raise ControlPlaneError(str(exc)) from exc
    _emit(io,"Local execution approval "+("withdrawn" if action=="withdraw" else "saved")+".")
    _emit(io,"AI Access remains separate. Live OS execution: NOT TESTED.")
    return 0


def run_local_execution_setup(plane,action="configure",io=None):
    if action not in ("status","configure","withdraw"):
        raise ControlPlaneError("Usage: system execution [status|configure|withdraw]")
    # The status asks nothing: a script or a remote shell without a terminal may read it.
    io=io or (_WIZARD_IO or TtyIO() if action=="status" else _io())
    if action!="status" and (plane.root not in (None,"","/") or os.geteuid()!=0
            or not isinstance(io,TtyIO) or not sys.stdin.isatty()):
        raise ControlPlaneError("Local execution changes require an interactive administrator on the installed host. No changes were applied.")
    try:
        return _local_execution_review(plane,io,action)
    except WizardCancelled:
        _emit(io,_cancel_message());return 1


def _approve_execution_exception(plane, name, io):
    import drlink_execution_exceptions as exceptions
    host = exceptions.find_host(plane, name)
    label = host["label"] or host["id"]
    _emit(io, "Exception for %s. Its Agent is from before execution approvals: it runs every allowed operation as its own "
              "account, %s, with that account's full rights on the host." % (label, exceptions.AGENT_ACCOUNT))
    _emit(io, "Better, without an exception — " + exceptions.UPDATE_THEN_APPROVE)
    account = _ask_text(io, "Account to approve (type its name)")
    permissions = [p.strip() for p in _ask_text(io, "Permissions, comma separated (%s)" % ", ".join(exceptions.PERMISSIONS)).split(",")]
    raw = _ask_text(io, "Days (1-%d)" % exceptions.EXECUTION_EXCEPTION_MAX_DAYS,
                    validate=lambda text: None if text.isascii() and text.isdigit() else "Enter a number of days.")
    _emit(io, "Host %s; account %s; permissions %s; %s day(s). AI Access Rules still decide who may use them." % (
        label, account, ", ".join(permissions), raw))
    if not _ask_yes_no(io, "Approve this exception?", default=False):
        raise WizardCancelled()
    result = exceptions.approve(plane, host["id"], account=account, permissions=permissions, days=int(raw),
                     approved_by=os.environ.get("SUDO_USER") or "root")
    _emit(io, "Exception approved until %s. End it earlier: sudo drlink system execution exception withdraw %s" % (
        result["expires_at"], label))


def run_execution_exception(plane, words, io=None):
    """``system execution exception [status | approve HOST | withdraw HOST]`` on the Server."""
    import drlink_execution_exceptions as exceptions
    if v24.detect_cli_role(plane.root) == "agent":
        raise ControlPlaneError("Exceptions are approved on the Server. On this host use: sudo drlink system execution configure")
    if words in ([], ["status"]):
        sys.stdout.write(exceptions.format_review(exceptions.review(plane.conn)))
        return 0
    if len(words) != 2 or words[0] not in ("approve", "withdraw"):
        raise ControlPlaneError("Usage: system execution exception [status | approve HOST | withdraw HOST]")
    io = io or _io()
    if plane.root not in (None, "", "/") or os.geteuid() != 0 or not isinstance(io, TtyIO) or not sys.stdin.isatty():
        raise ControlPlaneError("An exception needs an interactive administrator on this Server. No changes were applied.")
    try:
        if words[0] == "approve":
            _approve_execution_exception(plane, words[1], io)
            return 0
        if not _ask_yes_no(io, "Withdraw the exception for %s? AI operations stop there now" % words[1], default=False):
            raise WizardCancelled()
        result = exceptions.withdraw(plane, words[1])
        _emit(io, "Exception for %s withdrawn." % result["host"])
        if result["running"]:
            _emit(io, "%d operation(s) already run there; their Agent ends them by %s at the latest." % (
                result["running"], result["last_deadline"]))
        return 0
    except WizardCancelled:
        _emit(io, _cancel_message())
        return 1


def _configure_mcp_local_execution(plane, io):
    return run_local_execution_setup(plane,"configure",io)

def _guided_mcp_configuration(plane, io):
    from drlink_control_cli import _guide_mcp_server
    import drlink_mcp_tls as tls
    rc = _guide_mcp_server(plane, io=io)
    if rc:
        return rc
    view = tls.status_view(plane, plane.root)
    if not (view.get("frontend_available") and view.get("certificate") in (tls.STATUS_VALID, tls.STATUS_RENEWAL_DUE)
            and str(view.get("url","")).startswith("https://")):
        _emit(io, "MCP endpoint is not ready. Server execution was not changed.")
        return 0
    status = plane.native_mcp_runtime_status()
    _emit(io, "Server execution: %s (%s)" % (status["readiness"], status["reason"]))
    configured = status["readiness"] == "Configured" and status.get("full")
    try:
        prompt = ("Change existing Server execution profile?" if configured else
                  "Configure execution on This Server now? Optional for Managed Host-only access")
        if not _ask_yes_no(io, prompt, default=False):
            _emit(io, "Existing execution profile retained." if configured else
                  "Server execution not changed. Managed Host access uses central AI Access only.")
            return 0
        if _configure_mcp_local_execution(plane, io) != 0:
            # The administrator stopped this optional part. What was set before it stays.
            _emit(io, "MCP TLS settings retained. Server execution was not changed.")
            return 0
        status = plane.native_mcp_runtime_status()
        _emit(io, "Server execution: %s (%s)" % (status["readiness"], status["reason"]))
        if status["readiness"] != "Configured":
            _emit(io, "Server execution is not confirmed ready. Use system diagnostics mcp.")
        return 0
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        _emit(io, "MCP TLS settings retained. No further execution changes were applied.")
        return 0


def run_mcp_server_setup(plane: ControlPlane) -> int:
    """One shared connectivity and optional Server execution workflow."""
    from drlink_control_cli import dispatch
    if not wizard_available():
        raise ControlPlaneError("MCP Server Settings requires a TTY session. No changes were applied.")
    io = _io()
    try:
        choice = _ask_choice(io, "MCP Server Settings", ["Configure endpoint, TLS and Server execution", "Diagnostics"])
        if choice == "Diagnostics":
            return dispatch(["system", "diagnostics", "mcp"], root=plane.root, plane=plane)
        return _guided_mcp_configuration(plane, io)
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        sys.stdout.write(_cancel_message())
        return 0


def run_ai_identity_wizard(plane: ControlPlane, name: str, *, io=None) -> int:
    """Manage the existing AI Identity authentication lifecycle."""
    from drlink_control_cli import _ai_identity_action
    from drlink_v24_ai_identity import verify_client_credentials, WizardAuthCancelled
    import drlink_mcp_tls as tls
    io = io or _io()
    initial_tls = tls.load_state(plane)
    v24.validate_public_name(name, "AI Identity name")
    existing = plane.get_principal(name)
    _emit(io, "AI Identity: %s" % name)
    try:
        if existing is not None:
            _emit(io, "Authentication: %s; enabled: %s" % (existing["credential_status"], bool(existing["enabled"])))
            action = _ask_choice(io, "Manage AI Identity", ["Connect / reconnect", "Rotate credential", "Revoke credential", "Authentication method", "OAuth redirect"])
            if action != "Connect / reconnect":
                args = {
                    "Rotate credential": ["rotate"], "Revoke credential": ["revoke"],
                    "Authentication method": ["authentication"], "OAuth redirect": ["oauth-redirect"],
                }[action]
                if args[0] == "authentication":
                    args.append(_ask_choice(io, "Authentication method", ["oauth", "static-bearer"]))
                elif args[0] == "oauth-redirect":
                    args.append(_ask_text(io, "OAuth redirect URI"))
                if _ask_yes_no(io, "Apply reviewed authentication change?", default=False):
                    return _ai_identity_action(plane, name, args)
                raise WizardCancelled()
        provider = _ask_choice(io, "AI service connection", ["ChatGPT", "Claude", "Other remote MCP client", "Automation (existing client credentials)"])
        if provider.startswith("Automation"):
            if existing is None:
                raise ControlPlaneError("Client Credentials requires an existing provisioned AI Identity. No changes were applied.")
            result = verify_client_credentials(plane, name, io=io)
            _emit(io, "AI Identity verified: %s (%s)" % (name, result.get("grant") or "oauth"))
            return 0
        return _external_ai_connection(plane, name, io, provider)
    except (WizardCancelled, WizardAuthCancelled):
        if tls.load_state(plane) != initial_tls:
            _emit(io, "AI connection cancelled. Previously applied MCP Server settings remain; no new Identity approval was applied.")
        else:
            sys.stdout.write(_cancel_message())
        return 0


def _remote_service_destination_names(plane: ControlPlane) -> list:
    """Names an operator may type as a Remote Service destination (discovery only)."""
    names: list = []
    try:
        for row in v24.list_network_objects(plane):
            if row["name"] not in names:
                names.append(row["name"])
    except (OSError, ValueError, KeyError) as exc:
        raise ControlPlaneError("cannot list Remote Service destination objects") from exc
    try:
        for row in plane.conn.execute(
            "SELECT name FROM agent_object_catalog WHERE kind = 'network-object' ORDER BY name"
        ):
            if row["name"] not in names:
                names.append(row["name"])
    except sqlite3.OperationalError as exc:
        if "no such table" not in str(exc).lower():
            raise
    return names


def _remote_service_destination_error(plane: ControlPlane, value: str, names: list) -> Optional[str]:
    """Require a destination selector the Server can resolve before Review/Apply."""
    token = str(value or "").strip()
    identity = v24.load_agent_identity(getattr(plane, "root", None))
    host_name = str(identity.get("hostname") or identity.get("label") or "").strip()
    if token.lower() in {"this-host", "this_host", "self", host_name.lower()}:
        return None
    if token.casefold() in {str(name).casefold() for name in names}:
        return None

    try:
        address = str(ipaddress.ip_address(token))
        object_name = "lan-" + re.sub(r"[^A-Za-z0-9_-]+", "-", address).strip("-")
        guidance = (
            "On the Server, register this IP as a Network Object first:\n"
            "  sudo drlink set network-object %s type ip value %s"
            % (object_name[:64], address)
        )
    except ValueError:
        if FQDN_RE.fullmatch(token):
            object_name = "lan-" + re.sub(r"[^A-Za-z0-9_-]+", "-", token.rstrip(".")).strip("-")
            guidance = (
                "On the Server, register this FQDN as a Network Object first:\n"
                "  sudo drlink set network-object %s type fqdn value %s"
                % (object_name[:64], token.rstrip("."))
            )
        else:
            return (
                "'%s' is not a registered Network Object or supported Managed Host. "
                "Enter a name shown in the synchronized catalog, or register the target on the Server."
                % token
            )
    return (
        "'%s' is not registered in the synchronized Server catalog. Literal IP/FQDN values "
        "are not Remote Service destinations. %s\n"
        "Then run on this Agent Host:\n  sudo drlink system synchronize\n"
        "and retry using the registered Network Object name. No changes were applied."
        % (token, guidance)
    )


def _web_object_application(plane, service, *, agent):
    """Return classified application or ordinary TCP eligibility, never infer Web."""
    if agent:
        row = plane.conn.execute("SELECT payload FROM agent_object_catalog WHERE "
                                 "kind='service-object' AND name=? COLLATE NOCASE",(service,)).fetchone()
        if row:
            obj = json.loads(row["payload"])
            return (obj.get("application") or "tcp") if obj.get("type") == "tcp" else None
    obj = v24.get_service_object(plane,service)
    return (obj["application"] or "tcp") if obj and obj["type"] == "tcp" else None


def _reviewed_web_wizard(plane, io, name, *, client=None, initial=None):
    """One shared FQDN review/edit flow. No runtime write before Apply."""
    from frp_hostname import normalize_requested_hostname, WEB_ORIGIN_FIELDS, WEB_ORIGIN_CLI_FIELDS, normalize_web_origin_fields
    import drlink_mgmt_sync as mgmt
    import drlink_web_names as web_names
    from drlink_v24_cli import _agent_web_running, _connect_pending_web, _print_pending_web, _sync_web
    managed = client is not None
    if managed:
        current = v24.pending_web_managed_record(plane,client["id"],name)
        epoch = v24.current_server_epoch(plane)
        catalog = mgmt.build_catalog_payload(plane,machine_id=client["id"])
    else:
        catalog = mgmt.fetch_server_catalog(root=plane.root)
        epoch,records = mgmt.pending_web_catalog_records(catalog)
        current = next((r for r in records if r["name"].casefold()==name.casefold()),None)
        # A review/cancel must not refresh the persisted Agent projection.
        # The existing write path checks cached and reviewed identities at Apply.
    if initial is not None and current:
        raise ControlPlaneError("PUBLICATION_CONFLICT: review existing FQDN instead")
    if initial is None and not current:
        raise ControlPlaneError("Pending FQDN no longer exists")
    reviewed = (epoch,current["id"] if current else None,current["generation"] if current else None)
    if current:
        values = dict(current)
    else:
        objects = [r for r in catalog.get("serviceObjects",[])
                   if str(r.get("name","")).casefold()==initial["service"].casefold()]
        if len(objects)!=1 or objects[0].get("type")!="tcp":
            raise ControlPlaneError("FQDN requires an ordinary TCP Service Object")
        app=objects[0].get("application")
        if app not in ("http","https"):
            # Explicit per-publication override, not a change to the shared
            # Service Object, and never a guess based on its port or name.
            app=_ask_choice(io,"Origin application (explicit Web intent)",["http","https"])
        values = dict(destination=initial["destination"],service=initial["service"],
                      desired_enabled=initial["enabled"],application=app,public_scheme=app,
                      tls_mode="server" if app=="https" else None,
                      public_hostname=initial.get("public_hostname") or "auto",
                      hostname_intent="explicit" if initial.get("public_hostname") else "auto")
    original = dict(values)
    session = WizardSession("remote-service",name,"edit" if current else "create")

    def look(hostname):
        """The name this would become, from the Server; it is taken only when the plan is applied."""
        try:
            if not managed:
                return mgmt.preview_web_name_on_server(catalog,root=plane.root,name=name,hostname=hostname)
            from frp_server_config import load_config
            return web_names.preview(plane,client["id"],name,hostname,
                                     config=load_config(Path(plane.root or "/") / "etc/drlink/config.json"))
        except (ControlPlaneError,OSError) as exc:
            _emit(io,"ERROR: %s" % exc)
            return None

    seen = None
    while True:
        session.draft = dict(values)
        if values["public_hostname"] != original["public_hostname"] or not current:
            if seen is None or seen[0] != values["public_hostname"]:
                seen = (values["public_hostname"],look(values["public_hostname"]))
        else:
            seen = None
        expected = (seen[1] if seen else None) or {}
        shown = expected.get("hostname") or values["public_hostname"]
        if (expected.get("hostname_intent") or values["hostname_intent"]) == "auto" and shown != "auto":
            shown += " (automatic; Edit changes it)"
        dns = expected.get("dns") or {}
        action = _review_menu(io,session,[
            "Name        : %s" % name,
            "Destination : %s" % values["destination"],
            "Service     : %s" % values["service"],
            "Publication : FQDN",
            "Hostname    : %s" % shown,
            *(["DNS         : %s" % dns["detail"]] if dns.get("detail") and dns.get("state") != "NOT_CHECKED" else []),
            *(["To do       : %s" % dns["advice"]] if dns.get("advice") else []),
            "Application : %s" % values["application"],
            "Public Scheme: %s" % values["public_scheme"],
            "TLS Mode    : %s" % (values["tls_mode"] or "-"),
            "Enabled     : %s" % ("YES" if values["desired_enabled"] else "NO"),
            *["%s: %s" % (WEB_ORIGIN_CLI_FIELDS[k],values[k]) for k in WEB_ORIGIN_FIELDS if values.get(k)],
        ])
        if action == "cancel":
            sys.stdout.write(_cancel_message())
            return 0
        if action == "edit":
            field = _ask_choice(io,"Change field",["Enabled","Destination","Service Object",
                                "Hostname","Application","Public Scheme","TLS Mode",
                                "Origin Host","Origin TLS Name","Origin Trust"])
            if field == "Enabled":
                values["desired_enabled"] = _ask_yes_no(io,"Enabled",default=values["desired_enabled"])
            elif field == "Destination":
                values["destination"] = _ask_text(io,"Destination",default=values["destination"])
            elif field == "Service Object":
                values["service"] = _ask_choice(io,"Service Object",_supported_service_object_names(plane))
            elif field == "Hostname":
                def validate(value):
                    try:
                        normalize_requested_hostname(value)
                    except ValueError as exc:
                        return str(exc)
                    return None
                host = _ask_text(io,"Hostname (auto, a name such as portal, or a full DNS name)",
                                 default=values["public_hostname"],validate=validate)
                if host != values["public_hostname"]:
                    values["public_hostname"] = normalize_requested_hostname(host)
                    values["hostname_intent"] = "auto" if values["public_hostname"]=="auto" else "explicit"
            elif field == "Application":
                values["application"] = _ask_choice(io,"Origin application",["http","https"])
            elif field == "Public Scheme":
                scheme = _ask_choice(io,"Public Scheme",["http","https"])
                if scheme != values["public_scheme"]:
                    values["public_scheme"] = scheme
                    values["tls_mode"] = "server" if scheme=="https" else None
            elif field in ("Origin Host","Origin TLS Name","Origin Trust"):
                key=dict(zip(("Origin Host","Origin TLS Name","Origin Trust"),WEB_ORIGIN_FIELDS))[field]
                values[key]=_ask_text(io,field+" (none clears)",default=values.get(key) or "none")
            elif field == "TLS Mode":
                if values["public_scheme"] != "https":
                    _emit(io,"TLS Mode requires HTTPS public scheme.")
                else:
                    values["tls_mode"] = _ask_choice(io,"TLS Mode",["server","passthrough"] if values["application"]=="https" else ["server"])
            continue
        if values["tls_mode"]=="passthrough" and values["application"]!="https":
            _emit(io,"ERROR: Passthrough requires HTTPS origin. Edit or Cancel.")
            continue
        try:
            normalize_web_origin_fields({k:values[k] for k in WEB_ORIGIN_FIELDS if k in values},
                                       application=values["application"],tls_mode=values["tls_mode"])
        except ValueError as exc:
            _emit(io,"ERROR: %s. Edit or Cancel." % exc)
            continue
        fields = {"publication":"fqdn"}
        for key in WEB_ORIGIN_FIELDS:
            if values.get(key)!=original.get(key):
                fields[WEB_ORIGIN_CLI_FIELDS[key]]=values.get(key) or "none"
        for key,field in (("destination","destination"),("service","service"),
                          ("application","application"),("public_scheme","public-scheme"),
                          ("tls_mode","tls"),("desired_enabled","enabled")):
            if current is None or values[key]!=original[key]:
                if values[key] is not None:
                    fields[field] = ("yes" if values[key] else "no") if key=="desired_enabled" else values[key]
        if values["application"] != original["application"]:
            fields["public-scheme"] = values["public_scheme"]
        if current is None or any(values[k]!=original[k] for k in ("public_hostname","hostname_intent")):
            fields["hostname"] = values["public_hostname"]
        selector = mgmt.pending_web_selector_review(catalog,values["destination"],values["service"])
        if managed:
            result = v24.change_pending_web_managed(plane,client["id"],name,fields,reviewed=reviewed,selector_review=selector)
        else:
            result = v24.change_pending_web_agent(plane,name,fields,reviewed=reviewed,selector_review=selector)
        try:
            _sync_web(plane) if managed else _connect_pending_web(plane,result)
            _print_pending_web(result,observed={} if managed else _agent_web_running(plane),
                               **({"edit":"set managed-host %s remote-service" % client["id"]} if managed else {}))
        except KeyboardInterrupt:
            return _stopped(plane,plane.current_revision(),stored=True)
        return 0


def run_remote_service_wizard(plane: ControlPlane, name: str) -> int:
    io = _io()
    if v24.resolve_agent_pending_web_for_edit(plane,name):
        try:
            return _reviewed_web_wizard(plane,io,name)
        except (WizardCancelled,KeyboardInterrupt,EOFError):
            sys.stdout.write(_cancel_message())
            return 0
    existing = plane.conn.execute(
        "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,)
    ).fetchone()
    _emit(io, "%s Remote Service '%s'." % (
        "Editing existing" if existing else "Creating new", name
    ))
    session = WizardSession(
        "remote-service",
        name,
        "edit" if existing else "create",
        before=(
            {
                "Destination": existing["destination"],
                "Service": existing["service_object"],
                "Enabled": "YES" if existing["enabled"] else "NO",
                "Public Hostname": existing["public_hostname"] or "-",
            }
            if existing
            else {}
        ),
    )
    hostname_prompted = bool(existing)
    try:
        while True:
            session.inline.clear()
            known_destinations = _remote_service_destination_names(plane)
            dest = _ask_text(
                io,
                "Destination (this-host or registered Network Object / Managed Host)",
                default=session.draft.get("destination") or session.before.get("Destination") or "this-host",
                validate=lambda value: _remote_service_destination_error(
                    plane, value, known_destinations
                ),
                help_text=(
                    "Use this-host or a registered Network Object / Managed Host name. "
                    "Literal IP/FQDN values are not Remote Service destinations. "
                    "Synchronized names: %s."
                    % ", ".join(known_destinations[:12])
                    if known_destinations
                    else "Use this-host or a registered Network Object / Managed Host name. "
                         "Literal IP/FQDN values must first be registered on the Server."
                ),
            )
            # TCP / Fixed TCP only, judged by the effective type (Server definition first).
            svc_options = _supported_service_object_names(plane)
            service = _ask_choice(
                io,
                "Service Object",
                svc_options or ["ssh"],
                allow_create=[("service-object", "+ Create Service Object")],
            )
            if service == "+create:service-object":
                # Remote Services use exactly one TCP/Fixed TCP Service Object. Never
                # shadow an existing definition; the draft is applied only with the
                # Remote Service itself in one Change Plan (context-local atomicity).
                service = _inline_service_object(
                    io,
                    session,
                    types=("tcp", "fixed-tcp"),
                    existing=tuple(svc_options) + tuple(
                        r["name"] for r in plane.conn.execute(
                            "SELECT name FROM service_objects UNION "
                            "SELECT name FROM agent_object_catalog WHERE kind = 'service-object'")),
                    plane=plane,
                )

            stored_hostname = (existing["public_hostname"] if existing else None)

            def validate_public_hostname(value):
                token = str(value or "").strip()
                if token.lower() in ("", "-", "none", "off", "clear"):
                    return None
                from frp_hostname import normalize_public_hostname_change
                try:
                    normalize_public_hostname_change(stored_hostname, token)
                except (TypeError, ValueError) as exc:
                    return str(exc)
                return None

            if hostname_prompted:
                hostname = _ask_text(
                    io,
                    "Public hostname (optional; enter none to clear)",
                    default=(
                        session.draft.get("public_hostname")
                        if "public_hostname" in session.draft
                        else session.before.get("Public Hostname", "-")
                    ),
                    validate=validate_public_hostname,
                    help_text="FQDN only. Configure its DNS and TLS certificate to reach this Server endpoint.",
                ).strip()
                if hostname.lower() in ("-", "none", "off", "clear"):
                    hostname = ""
                elif hostname:
                    from frp_hostname import normalize_public_hostname_change
                    hostname = normalize_public_hostname_change(stored_hostname, hostname) or ""
            else:
                hostname = str(session.draft.get("public_hostname") or "")
            enabled = _ask_yes_no(
                io,
                "Enabled",
                default=(
                    bool(session.draft["enabled"])
                    if "enabled" in session.draft
                    else session.before.get("Enabled", "YES") == "YES"
                ),
            )
            session.draft = {
                "destination": dest, "service": service, "public_hostname": hostname,
                "enabled": enabled,
            }
            shown = {"Destination": dest, "Service": service, "Public Hostname": hostname or "-",
                     "Enabled": "YES" if enabled else "NO"}
            hostname_review = "Public Hostname: %s" % (hostname or "-")
            if not hostname_prompted:
                hostname_review += " (optional; select Edit to set)"
            if (not existing and not session.inline
                    and v24.agent_new_web_fqdn_first(plane, name, service)
                    and _ask_choice(io, "Publication (new Web service)",
                                    ["FQDN (default)",
                                     "Port (legacy, explicit)"]).startswith("FQDN")):
                return _reviewed_web_wizard(plane,io,name,initial=session.draft)
            action = _review_menu(
                io,
                session,
                [
                    "Name        : %s" % name,
                    "Destination : %s" % dest,
                    "Service     : %s" % service,
                    "Publication : Port",
                    hostname_review,
                    "Enabled     : %s" % ("YES" if enabled else "NO"),
                    *filter(None, (v24.managed_host_address_notice(plane, dest),)),
                    *(v24.remote_service_retarget_notice(plane, name, destination=dest, service=service) or "").splitlines(),
                ],
                offer_web=not existing and not session.inline and _web_object_application(plane,service,agent=True) in ("tcp","http","https"),
                draft=shown,
            )
            if action == "web":
                return _reviewed_web_wizard(plane,io,name,initial=session.draft)
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                hostname_prompted = True
                continue
            reachable = v24.detect_server_reachable(plane)
            # The new objects in a short transaction of their own. The service then takes
            # the synchronization lock, talks to the Server and starts the connection, as
            # the one-line command does; inside a batch it would only be stored.
            if _reachable_drafts(session, (dest, service)):
                _apply_inline_then(plane, session, lambda: None, roots=(dest, service))
                session.inline.clear()
            result = v24.set_remote_service_agent(
                plane,
                name,
                destination=dest,
                service=service,
                public_hostname=hostname,
                enabled=enabled,
                oneshot=True,
                root=plane.root,
                server_reachable=reachable,
            )
            sys.stdout.write(
                v24.format_remote_service_view(
                    result.get("view")
                    or {
                        "name": name,
                        "destination": dest,
                        "service": service,
                        "status": "HEALTHY",
                        "endpoint": "-",
                    }
                )
            )
            return 1 if result.get("activation_failed") else 0
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_managed_remote_service_wizard(plane: ControlPlane, host: str, name: str) -> int:
    """Server-side reviewed Remote Service request using existing wizard controls."""
    if not wizard_available():
        raise ControlPlaneError("Interactive Remote Service wizard requires a TTY session.")
    client = plane.require_client(host)
    name = v24.validate_public_name(name, "Remote Service name")
    existing = v24._managed_remote_service_definition(plane, client["id"], name)
    io = _io()
    if v24.pending_web_managed_record(plane,client["id"],name):
        try:
            return _reviewed_web_wizard(plane,io,name,client=client)
        except (WizardCancelled,KeyboardInterrupt,EOFError):
            sys.stdout.write(_cancel_message())
            return 0
    session = WizardSession("remote-service", name, "edit" if existing else "create",
                            before=existing or {})
    revision = plane.current_revision()
    requests = plane.conn.execute("SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0]
    try:
        while True:
            session.inline.clear()
            destination = _ask_text(io, "Destination (this-host or Network Object)",
                                    default=session.draft.get("destination") or
                                    (existing or {}).get("destination") or "this-host")
            services = [r["name"] for r in plane.conn.execute(
                "SELECT name FROM service_objects WHERE type IN ('tcp','fixed-tcp') ORDER BY name")]
            service = _ask_choice(
                io, "Service Object", services,
                allow_create=[("service-object", "+ Create Service Object")])
            if service == "+create:service-object":
                # Same inline creation as the local wizard: TCP / Fixed TCP only, never shadowing
                # any existing Service Object name. The draft is committed only together with the
                # queued request in one Change Plan, so Cancel or a refused request leaves nothing.
                service = _inline_service_object(
                    io, session, types=("tcp", "fixed-tcp"),
                    existing=tuple(r["name"] for r in plane.conn.execute("SELECT name FROM service_objects")),
                    plane=plane)
            enabled = _ask_yes_no(
                io,
                "Enabled",
                default=(
                    bool(session.draft["enabled"])
                    if "enabled" in session.draft
                    else bool((existing or {}).get("enabled", True))
                ),
            )
            if (not existing and not session.inline
                    and v24.managed_new_web_fqdn_first(plane, client["id"], name, service)
                    and _ask_choice(io, "Publication (new Web service)",
                                    ["FQDN (default)",
                                     "Port (legacy, explicit)"]).startswith("FQDN")):
                return _reviewed_web_wizard(plane,io,name,client=client,initial={
                    "destination": destination, "service": service, "enabled": enabled})
            stored_hostname = (existing or {}).get("public_hostname")

            def validate_managed_public_hostname(value):
                token = str(value or "").strip()
                if token.casefold() in ("", "none", "off", "clear", "-"):
                    return None
                from frp_hostname import normalize_public_hostname_change
                try:
                    normalize_public_hostname_change(stored_hostname, token)
                except (TypeError, ValueError) as exc:
                    return str(exc)
                return None

            hostname = _ask_text(
                io, "Public Hostname (FQDN or none to clear)",
                default=(session.draft["public_hostname"] if "public_hostname" in session.draft
                         else (existing or {}).get("public_hostname")) or "none",
                validate=validate_managed_public_hostname,
                help_text="FQDN only. Configure its DNS and TLS certificate before applying.")
            hostname = hostname.strip()
            if hostname.casefold() in ("none", "off", "clear", "-"):
                hostname = ""
            elif hostname:
                from frp_hostname import normalize_public_hostname_change
                hostname = normalize_public_hostname_change(stored_hostname, hostname) or ""
            session.draft = {"destination": destination, "service": service, "enabled": enabled,
                             "public_hostname": hostname}
            action = _review_menu(io, session, [
                "Managed Host : %s" % (client["label"] or client["id"]),
                "Name         : %s" % name,
                "Destination  : %s" % destination,
                "Service      : %s" % service,
                "Publication  : Port",
                "Enabled      : %s" % ("YES" if enabled else "NO"),
                "Hostname     : %s" % (hostname or "-"),
                "Apply        : queued for owning Agent; no access policy change",
                *(v24.remote_service_retarget_notice(plane, name, destination=destination, service=service,
                                                     client_id=client["id"]) or "").splitlines(),
            ], offer_web=not existing and not session.inline and _web_object_application(plane,service,agent=False) in ("tcp","http","https"))
            if action == "web":
                return _reviewed_web_wizard(plane,io,name,client=client,initial=session.draft)
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
                continue
            def queue():
                kwargs = {}
                if hostname != str((existing or {}).get("public_hostname") or ""):
                    kwargs["public_hostname"] = hostname
                return v24.queue_managed_remote_service(
                    plane, client["id"], name, destination=destination, service=service,
                    enabled=enabled, expected_definition=existing, **kwargs)

            if session.inline:
                # One Change Plan: the draft Service Object(s) and the queued request commit
                # together or not at all (a refused request never leaves a stray object).
                result = plane._mutate(
                    "set managed-host remote-service request", "Queue Managed Host Remote Service",
                    lambda: _apply_inline_then(plane, session, queue))
            else:
                result = queue()
            sys.stdout.write("Remote Service request: %s (PENDING Agent application)\n" % result["id"])
            return 0
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        return _stopped(plane, revision, stored=plane.conn.execute(
            "SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0] != requests)


def _stopped(plane: ControlPlane, revision: int, *, stored: bool = False) -> int:
    """Ctrl-C can come after the change was stored, while its effect is being checked."""
    if plane.current_revision() == revision and not stored:
        sys.stdout.write(_cancel_message())
        return 0
    sys.stdout.write("Interrupted. The change is stored; whether it is in effect was not checked.\n"
                     "Look at the present state: show status, system diagnostics\n")
    return 1


WIZARDS = {
    "network-object": run_network_object_wizard,
    "network-group": run_network_group_wizard,
    "service-object": run_service_object_wizard,
    "service-group": run_service_group_wizard,
    "permission-object": run_permission_object_wizard,
    "permission-group": run_permission_group_wizard,
    "remote-access": lambda p, n: run_access_rule_wizard(p, "remote-access", n),
    "internet-access": lambda p, n: run_access_rule_wizard(p, "internet-access", n),
    "ai-access": run_ai_access_wizard,
    "ai-identity": run_ai_identity_wizard,
    "remote-service": run_remote_service_wizard,
}


def run_wizard(plane: ControlPlane, resource: str, name: Optional[str]) -> int:
    fn = WIZARDS.get(resource)
    if not fn:
        raise ControlPlaneError("No guided wizard for resource '%s'" % resource)
    if not wizard_available():
        raise ControlPlaneError(
            "ERROR:\nInteractive %s wizard requires a TTY session.\n\nNo changes were applied."
            % resource.replace("-", " ").title().replace("Ai ", "AI ")
        )
    revision = plane.current_revision()
    try:
        if resource in ("ai-identity", "ai-access"):
            io = _io()
            if name is None:
                if resource == "ai-access":
                    _emit(io, "Create or edit a named AI Access Rule. Use set ai-access enabled/disabled to control the entire AI Access policy, not an individual Rule.")
                else:
                    _emit(io, "AI Identity is authentication only; create a separate AI Access Rule to grant access.")
                def validate_name(value):
                    try:
                        v24.validate_public_name(value)
                    except ControlPlaneError as exc:
                        return str(exc)
                    return None
                name = _ask_text(io, "AI Identity name" if resource == "ai-identity" else "AI Access Rule name",
                                 validate=validate_name)
            return fn(plane, name, io=io)
        if name is None:
            raise ControlPlaneError("Name is required.")
        return fn(plane, name)
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        return _stopped(plane, revision)

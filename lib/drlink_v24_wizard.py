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
import shlex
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


class WizardRewind(Exception):
    """`0` on a later step: the step before it is asked again. Nothing was applied."""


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


class RewindIO(WizardIO):
    """The answers of one Wizard, so that `0` leads back to the step before.

    A Wizard asks and reads until Apply, and changes nothing before it. Going back
    therefore starts it again and gives it the earlier answers without showing the
    steps a second time. What a Wizard did apply is never repeated: ``settle``.
    """

    def __init__(self, inner: WizardIO):
        self.inner = inner
        self.answers: list[str] = []
        self.replay: list[str] = []

    def write(self, text: str) -> None:
        if not self.replay:
            self.inner.write(text)

    def ask(self, prompt: str = "") -> str:
        raw = self.replay.pop(0) if self.replay else self.inner.ask(prompt)
        self.answers.append(raw)
        return raw

    def ask_secret(self, prompt: str = "") -> str:
        # Never kept: a step after a secret starts anew.
        value = self.inner.ask_secret(prompt)
        self.settle()
        return value

    def settle(self) -> None:
        """Something took effect here. `0` does not lead back across it."""
        self.answers, self.replay = [], []


class SpoolIO(WizardIO):
    """Scripted input shared with the shell menu: one line for each prompt."""

    def __init__(self, path: str, position: str):
        self.path, self.position = path, position

    def write(self, text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()

    def ask(self, prompt: str = "") -> str:
        self.write(prompt)
        lines = Path(self.path).read_text(encoding="utf-8").splitlines()
        at = int(Path(self.position).read_text(encoding="ascii").strip() or 0)
        if at >= len(lines):
            self.write("\nEnd of input. Cancelled.\n")
            raise WizardCancelled()
        Path(self.position).write_text("%d\n" % (at + 1), encoding="ascii")
        self.write(lines[at] + "\n")
        return lines[at]


def is_terminal(io: WizardIO) -> bool:
    """A person at a terminal of this host, not scripted answers."""
    return isinstance(getattr(io, "inner", io), TtyIO)


def _can_go_back(io: WizardIO) -> bool:
    return isinstance(io, RewindIO) and bool(io.answers)


def _zero_label(io: WizardIO) -> str:
    return "Back" if _can_go_back(io) else "Cancel"


def _forget(io: WizardIO) -> None:
    """The last input was no answer of this step: help, or a value that was refused."""
    if isinstance(io, RewindIO):
        io.answers.pop()
        io.replay = []


def _settled(io: WizardIO, answer: str) -> str:
    """Keep the meaning of an answer, not the number it had in a list that may change."""
    if isinstance(io, RewindIO) and io.answers:
        io.answers[-1] = answer
    return answer


def _zero(io: WizardIO):
    """`0`: the step before, or the end of the Wizard on its first step."""
    _forget(io)
    if _can_go_back(io):
        raise WizardRewind()
    raise WizardCancelled()


def settle(io: WizardIO) -> None:
    if isinstance(io, RewindIO):
        io.settle()


def back(io: WizardIO):
    """Edit at a Review without fields of its own: the step before it is asked again."""
    _zero(io)


def rewindable(io: WizardIO, run: Callable[[WizardIO], Any], *, separate: bool = False) -> Any:
    """Run a Wizard with `0` as the way back. One called inside another shares its steps.

    ``separate`` starts steps of its own: `0` on the first of them ends only this one.
    """
    if isinstance(io, RewindIO) and not separate:
        return run(io)
    current, before = RewindIO(getattr(io, "inner", io)), _WIZARD_IO
    set_wizard_io(current)
    try:
        while True:
            try:
                return run(current)
            except WizardRewind:
                current.replay, current.answers = current.answers[:-1], []
    finally:
        set_wizard_io(before)


def replaying(io: WizardIO) -> bool:
    return isinstance(io, RewindIO) and bool(io.replay)


def aside(io: WizardIO, run: Callable[[WizardIO], Any], *, answer: Optional[Callable[[Any], str]] = None) -> Any:
    """A part that takes effect at once, in the middle of a Wizard that has stored nothing yet.

    It has steps of its own. Cancelled, it leads back to the step before it. Afterwards `0`
    still leads back through the steps before it: ``answer`` turns the choice that led here
    into the one that names the result, so that going back does not do it a second time.
    """
    try:
        result = rewindable(io, run, separate=True)
    except WizardCancelled:
        if _can_go_back(io):
            raise WizardRewind()
        raise
    if answer is not None:
        _settled(io, answer(result))
    return result


def _io() -> WizardIO:
    if _WIZARD_IO is not None:
        return _WIZARD_IO
    env = os.environ.get("DRLINK_WIZARD_ANSWERS")
    if env is not None:
        answers = env.split("\n") if env else []
        return ScriptedIO(answers)
    spool = os.environ.get("DRLINK_WIZARD_SPOOL")
    if spool:
        return SpoolIO(spool, spool + ".pos")
    if sys.stdin.isatty() and sys.stdout.isatty():
        return TtyIO()
    raise ControlPlaneError(
        "ERROR:\nInteractive wizard requires a TTY session.\n\nNo changes were applied."
    )


def wizard_available() -> bool:
    if _WIZARD_IO is not None:
        return True
    if os.environ.get("DRLINK_WIZARD_ANSWERS") is not None or os.environ.get("DRLINK_WIZARD_SPOOL"):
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
    if _can_go_back(io):
        _emit(io, "  0   Go back to the step before. Your other answers are kept.")
        _emit(io, "  c   Cancel the Wizard. No changes are applied (cancel also works).")
    else:
        _emit(io, "  0   Cancel the Wizard. No changes are applied (c or cancel also work).")


def _menu_selection_error(io: WizardIO, raw: str, lo: int, hi: int) -> None:
    if _looks_like_drlink_command(raw):
        _emit(
            io,
            "ERROR:\n"
            "This prompt is waiting for a menu selection (%d-%d).\n\n"
            "The entered text looks like a DRLink command.\n\n"
            "Enter %s to cancel this Wizard,\n"
            "then run the command at the drlink> prompt.\n\n"
            "No changes were applied." % (lo, hi, "c" if _can_go_back(io) else "0"),
        )
        return
    _emit(
        io,
        "ERROR: Invalid selection. Select %d-%d, ? for help, or 0 to %s. "
        "Stay on this step." % (lo, hi, "go back" if _can_go_back(io) else "cancel"),
    )


def _ask_choice(io: WizardIO, title: str, options: list[str], *, allow_create: list[tuple[str, str]] = None, aliases: Optional[dict[str, str]] = None,
                default: Optional[str] = None, zero: Optional[str] = None, present: Optional[dict[str, str]] = None,
                notes: Optional[dict[str, str]] = None, marks: Optional[dict[str, str]] = None) -> str:
    """Return selected option text, or '+create:<kind>' for inline create markers.

    ``default`` is the present value of what is edited; Enter keeps it. ``present`` is shown
    beside an option (its value now) and is no part of the answer; neither are ``notes``, what an option stands for,
    and ``marks``, such as "current".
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
            _emit(io, "%d) %s%s" % (idx, _described(opt, (notes or {}).get(opt)), "  [now: %s]" % present[opt] if present and present.get(opt) else
                                        "  [%s]" % marks[opt] if marks and marks.get(opt) else ""))
            mapping[str(idx)] = opt
            idx += 1
        for kind, label in allow_create or []:
            token = "+create:%s" % kind
            _emit(io, "%d) %s" % (idx, label))
            mapping[str(idx)] = token
            idx += 1
        _emit(io, "0) %s" % (zero or _zero_label(io)))
        _emit(io, "? Help")
        raw = io.ask("Select [%s]: " % default if default else "Select: ").strip()
        if raw == "?":
            _forget(io)
            _wizard_help(
                io,
                title.split("\n")[0],
                ["  1-%d  Choose that option and continue." % max(1, idx - 1)]
                + (["  Press Enter alone to keep the present value [%s]." % default] if default else []),
            )
            continue
        if not raw and default:
            return _settled(io, default)
        if raw == "0":
            _zero(io)
        if _is_cancel(raw):
            raise WizardCancelled()
        if raw in mapping:
            return _settled(io, mapping[raw])
        # Keep stable typed selectors when a friendly display label is used.
        if aliases and raw.lower() in aliases:
            return _settled(io, aliases[raw.lower()])
        # allow typing the option name directly
        for opt in list(options) + [token for token in mapping.values() if token.startswith("+create:")]:
            if raw.lower() == opt.lower():
                return _settled(io, opt)
        _forget(io)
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
            _forget(io)
            _wizard_help(io, prompt, lines)
            continue
        if _is_cancel(raw):
            raise WizardCancelled()
        if raw == "0":      # in every field; no value of any Wizard is a lone 0
            _zero(io)
        if not raw and default is not None:
            raw = default
        if validate:
            err = validate(raw)
            if err:
                _forget(io)
                # A sentence made for a command: within a step only its reason counts.
                _emit(io, "ERROR: %s" % str(err).removeprefix("ERROR:").split("\n\nNo changes were applied")[0].strip())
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
            _forget(io)
            _wizard_help(io, prompt, lines)
            continue
        if raw == "0":
            _zero(io)
        if _is_cancel(raw):
            raise WizardCancelled()
        if not raw and default is not None:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        _forget(io)
        _emit(io, "ERROR: Enter y or n. Enter ? for help or 0 to %s." % ("go back" if _can_go_back(io) else "cancel"))


def _ask_several(io: WizardIO, title: str, options: list[str], *, chosen=(), none: Optional[str] = None) -> list[str]:
    """Several of ``options`` by their numbers; ``chosen`` are kept by Enter alone."""
    chosen = [opt for opt in options if opt in chosen]
    while True:
        _emit(io, "")
        _emit(io, title)
        _emit(io, "-" * len(title.split("\n")[0]))
        for number, opt in enumerate(options, 1):
            _emit(io, "%d) %s%s" % (number, opt, "  [selected]" if opt in chosen else ""))
        if none:
            _emit(io, "n) %s" % none)
        _emit(io, "0) %s" % _zero_label(io))
        _emit(io, "? Help")
        keep = ",".join(str(options.index(opt) + 1) for opt in chosen)
        raw = io.ask("Select one or more, such as 1,2%s: " % (" [%s]" % keep if keep else "")).strip()
        if raw == "?":
            _forget(io)
            _wizard_help(io, title.split("\n")[0], ["  Enter the numbers, separated by commas. Order does not matter."]
                         + (["  Press Enter alone to keep the selected ones."] if keep else [])
                         + (["  n  %s." % none] if none else []))
            continue
        if raw == "0":
            _zero(io)
        if _is_cancel(raw):
            raise WizardCancelled()
        if none and raw.lower() == "n":
            return []
        if not raw and chosen:
            _settled(io, "\n".join(chosen))
            return chosen
        words = [w.strip() for w in raw.split("\n" if "\n" in raw else ",")]
        found = [options[int(w) - 1] if w.isascii() and w.isdigit() and 0 < int(w) <= len(options) else
                 next((opt for opt in options if opt.casefold() == w.casefold()), None) for w in words]
        if raw and None not in found:
            picked = [opt for opt in options if opt in found]
            _settled(io, "\n".join(picked) if len(picked) > 1 else picked[0])
            return picked
        _forget(io)
        _menu_selection_error(io, raw, 1, len(options))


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
        drafts = session.inline if roots is None else _reachable_drafts(session, roots)
        ordinary = []
        for draft in drafts:
            if draft.kind in ("network-object", "network-group", "service-object", "service-group",
                              "permission-object", "permission-group"):
                ordinary.append({"kind": draft.kind, "name": draft.name, **draft.fields})
        v24.create_new_objects(plane, ordinary)
        for draft in drafts:
            if draft.kind in ("network-object", "network-group", "service-object", "service-group",
                              "permission-object", "permission-group"):
                continue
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
                    **({"application": draft.fields["application"]} if draft.fields.get("application") else {}),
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
                   apply_fn: Callable[[], Any], roots=None, *, io: WizardIO, reviewed=None,
                   reviewed_definitions=None, shown: bool = False) -> Any:
    """One atomic Change Plan for a Wizard Apply; an unchanged Apply writes no revision (F-09).

    The inline drafts and the primary write share one transaction. When no draft is applied
    and the primary write reports that the stored definition is already current, the
    transaction is rolled back with the control plane's own no-op signal, so a re-confirmed
    unchanged Object or Group leaves the revision, audit and runtime untouched.

    ``reviewed`` is what `_reviewed` returned when the Review was prepared: a change that
    somebody else made since then is not overwritten. ``shown`` says that the Review was the
    whole effect of a new entry, so that Apply is not followed by the same question again.
    """
    unchanged: dict = {}

    def writer(confirmed):
        if reviewed is not None and _reviewed(plane, *reviewed[:2]) != reviewed:
            raise ConcurrencyError("It was changed while this Wizard was open.\nNo changes were applied.\n"
                                   "Review the current state and try again.")
        if reviewed_definitions is not None:
            v24.refuse_changed_definitions(plane, reviewed_definitions)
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

    def apply(confirmed):
        return plane._mutate(command, summary, lambda: writer(confirmed))

    try:
        if shown:
            try:
                return apply(None)
            except ConfirmationRequired as exc:
                return apply(str(exc))
        return _ask_impact(io, apply)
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
            if p.isascii() and p.isdigit() and 1 <= int(p) <= 65535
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
                 offer_move=False, draft: Optional[dict] = None) -> str:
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
    if offer_move:
        _emit(io, "%d) Move to a Port" % (5 if offer_web else 4))
    _emit(io, "0) Back" if _can_go_back(io) else "0) Cancel (same as 3)")
    _emit(io, "? Help")
    while True:
        raw = io.ask("Select: ").strip()
        if raw == "?":
            _forget(io)
            _wizard_help(
                io,
                "Review",
                [
                    "  1  Apply the change shown above.",
                    "  2  Edit the values again.",
                    "  3  Cancel without applying.",
                ] + (["  4  Review publication by hostname instead of a Port."] if offer_web else [])
                  + (["  %d  Move the published hostname to a Port." % (5 if offer_web else 4)] if offer_move else []),
            )
            continue
        if offer_web and raw == "4":
            return "web"
        if offer_move and raw == ("5" if offer_web else "4"):
            return "move-port"
        if raw in ("1", "apply"):
            return "apply"
        if raw in ("2", "edit"):
            return "edit"
        if raw == "0" and isinstance(io, RewindIO) and len(io.answers) > 1:
            _zero(io)
        if raw in ("3", "0", "cancel", "c"):
            return "cancel"
        _forget(io)
        if _looks_like_drlink_command(raw):
            _emit(
                io,
                "ERROR:\n"
                "This prompt is waiting for a menu selection (1-3).\n\n"
                "The entered text looks like a DRLink command.\n\n"
                "Enter 3 to cancel this Wizard,\n"
                "then run the command at the drlink> prompt.\n\n"
                "No changes were applied.",
            )
            continue
        _emit(io, "ERROR: Invalid selection. Type %s, ? for help, or 0 to %s." %
              ("1, 2, 3" + (", 4" if offer_web or offer_move else "") + (", 5" if offer_web and offer_move else ""),
               "go back" if _can_go_back(io) else "cancel"))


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
            if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= len(presets):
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
                        if p.isascii() and p.isdigit() and 1 <= int(p) <= 65535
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


def _described(name: str, note: Optional[str]) -> str:
    return "%s \u2014 %s" % (name, note) if note else name


def os_hostname(client) -> str:
    """"(OS hostname: x)" of a Managed Host: its name here is chosen at the enrollment and can be another one."""
    reported = str(client["hostname"] or "").strip()
    return "(OS hostname: %s)" % reported if reported else "(OS hostname not reported)"


def _address_note(kind: str, value) -> str:
    kind, value = str(kind or "").lower().replace("-", "_"), str(value or "").strip()
    if kind == "fqdn":
        return "FQDN: %s (name only; its address is not looked up here)" % value
    if kind in ("network", "cidr"):
        return {"0.0.0.0/0": "All IPv4 addresses (0.0.0.0/0)", "::/0": "All IPv6 addresses (::/0)"}.get(value, "CIDR: %s" % value)
    return "IP: %s" % value


def network_note(plane: ControlPlane, name: str, session: Optional[WizardSession] = None) -> str:
    """What a Network Object or Group stands for, from what is stored or drafted. Nothing is looked up for it."""
    for draft in session.inline if session else ():
        if draft.kind in ("network-object", "network-group") and draft.name.casefold() == str(name).casefold():
            return _members_note("Network Group", draft.fields.get("members", ())) if draft.kind == "network-group" else (
                _address_note(draft.fields.get("type"), draft.fields.get("value")))
    obj = plane.get_object(name)
    if obj is not None and obj["type"] == "managed_endpoint":
        client = plane.conn.execute("SELECT c.hostname FROM managed_endpoints e JOIN clients c ON c.id=e.client_id "
                                    "WHERE e.object_id=?", (obj["id"],)).fetchone()
        return "Managed Host" + ("; " + os_hostname(client)[1:-1] if client else "")
    if obj is not None:
        values = plane._object_values(obj["id"])
        return _address_note(obj["type"], values[0]) + (" and %d more" % (len(values) - 1) if len(values) > 1 else "") if values else "no value"
    group = plane.conn.execute("SELECT id FROM object_groups WHERE name=? COLLATE NOCASE", (name,)).fetchone()
    return _members_note("Network Group", plane._expand_group_members(group["id"], set())) if group else ""


def _members_note(kind: str, members, names=()) -> str:
    return "%s, %d member%s%s" % (kind, len(members), "" if len(members) == 1 else "s", ": " + ", ".join(names) if names else "")


def service_note(plane: ControlPlane, name: str, session: Optional[WizardSession] = None) -> str:
    """Protocol and port of a Service Object, or the members of a Service Group."""
    for draft in session.inline if session else ():
        if draft.kind in ("service-object", "service-group") and draft.name.casefold() == str(name).casefold():
            members = draft.fields.get("members", ())
            return _members_note("Service Group", members, members[:5]) if draft.kind == "service-group" else (
                _port_note(draft.fields.get("type"), draft.fields.get("port")))
    row = v24.get_service_object(plane, name)
    if row is not None:
        return _port_note(row["type"], row["port"])
    group = plane.conn.execute("SELECT id FROM service_groups WHERE name=? COLLATE NOCASE", (name,)).fetchone()
    if group is None:
        return ""
    members = [r["name"] for r in plane.conn.execute(
        "SELECT s.name FROM service_group_members m JOIN service_objects s ON s.id=m.service_object_id "
        "WHERE m.group_id=? ORDER BY s.name COLLATE NOCASE", (group["id"],))]
    return _members_note("Service Group", members, members[:5])


def _port_note(kind, port) -> str:
    return "%s/%s" % ({"fixed-tcp": "Fixed TCP"}.get(str(kind or "").lower(), str(kind or "tcp").upper()), port)


def _select_network_selector(
    io: WizardIO, plane: ControlPlane, session: WizardSession, title: str, *, internet_dest: bool = False,
    default: Optional[str] = None,
) -> str:
    options = [r["name"] for r in v24.list_network_objects(plane)]
    options += [d.name for d in session.inline if d.kind in ("network-object", "network-group")]
    for g in plane.conn.execute("SELECT name FROM object_groups ORDER BY name"):
        if g["name"] not in options:
            options.append(g["name"])
    if title == "Source":
        _emit(io, "Choosing a Managed Host address selects every Host at that address. Choose an IP/CIDR Network Object to select an address range.")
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
            notes={name: network_note(plane, name, session) for name in options},
        )
        if choice == "+create:network-object":
            return _inline_network_object(io, session, plane)
        if choice == "+create:network-group":
            created = _inline_network_group(io, plane, session)
            if internet_dest:
                problem = _internet_destination_problem(plane, session, created)
                if problem:
                    _emit(io, problem + " Choose a group containing only network destinations.")
                    continue
            return created
        if internet_dest:
            problem = _internet_destination_problem(plane, session, choice)
            if problem:
                _emit(io, problem + " Stay on this step.")
                continue
        if title == "Source":
            obj = plane.get_object(choice)
            if obj and obj["type"] == "managed_endpoint":
                problem = plane.unprovable_source(obj["id"])
                if problem:
                    _emit(io, problem + " Choose all Hosts at this address, or an IP/CIDR Network Object.")
                    continue
        return choice


def _internet_destination_problem(plane: ControlPlane, session: WizardSession, name: str) -> Optional[str]:
    """Reject a Managed Host anywhere in an Internet destination group, including inline drafts."""
    drafts = {draft.name.casefold(): draft for draft in session.inline
              if draft.kind in ("network-object", "network-group")}
    seen = set()

    def visit(item):
        folded = str(item).casefold()
        if folded in seen:
            return False
        seen.add(folded)
        draft = drafts.get(folded)
        if draft is not None:
            if draft.kind == "network-object":
                return str(draft.fields.get("type", "")).casefold() in ("managed_endpoint", "managed-endpoint")
            return any(visit(member) for member in draft.fields.get("members", ()))
        obj = plane.get_object(item)
        if obj is not None:
            return obj["type"] == "managed_endpoint"
        group = plane.conn.execute("SELECT id FROM object_groups WHERE name=? COLLATE NOCASE", (item,)).fetchone()
        if group is None:
            return False
        return any(member["type"] == "managed_endpoint"
                   for member in plane._expand_group_members(group["id"], set()))

    if visit(name):
        return "ERROR: Managed Host cannot be used as an Internet Access destination, directly or through a Network Group."
    return None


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
        notes={name: service_note(plane, name, session) for name in options},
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


EXPIRY_NOTE = "Expiry stops NEW access only; sessions and jobs already admitted are not ended."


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
        "  " + EXPIRY_NOTE,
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


EXPIRY_CHOICES = (("Permanent (no end)", "never"), ("1 hour", "1h"), ("24 hours", "24h"), ("7 days", "7d"))


def _ask_expires(io: WizardIO, *, previous: str = "", stored: Optional[str] = None, existing: bool = False) -> str:
    """How long a Rule is valid: every new and every changed Rule says so, and nothing is assumed.

    "" keeps what is stored. ``previous`` is the choice made earlier in the same Wizard, ``stored`` the
    end of an ``existing`` Rule.
    """
    import drlink_rule_expiry as rx

    options = dict(EXPIRY_CHOICES)
    other = "Custom duration or expiration"
    default = None
    if existing:
        keep = "Keep the present setting: %s" % (rx.format_expiry(stored) if stored else "permanent")
        options = {keep: "", **options}
        default = keep
    if previous:
        default = next((label for label, value in options.items() if value == previous), None)
        if default is None:
            default = "%s (chosen before)" % previous
            options[default] = previous
    choice = _ask_choice(io, "How long should this rule remain active?", list(options) + [other], default=default, aliases={
        **{value: label for label, value in options.items() if value}, "permanent": EXPIRY_CHOICES[0][0]})
    if choice != other:
        return options[choice]

    def validate(raw: str) -> Optional[str]:
        try:
            rx.parse_expires(raw)
        except ValueError as exc:
            return str(exc)
        return None

    _emit(io, "Enter a duration (e.g. 90m, 3d) or an expiration date and time with a timezone offset.")
    return _ask_text(io, "Duration or expiration (e.g. 3d, or 2027-01-31T18:00:00+09:00)", validate=validate,
                     help_text="The end stops NEW access only; admitted sessions and jobs are not ended.")


def _expiry_after_choice(stored, choice: str):
    """Expiry the Review shows: the stored one, or the one the operator just chose."""
    if not choice:
        return stored
    import drlink_rule_expiry as rx

    return rx.parse_expires(choice)


def _rule_effect_lines(plane_key: str, mode, enforcement, enabled: bool, ends) -> list[str]:
    """What this one Rule does, apart from what the policy and the other Rules do. Nothing is decided here."""
    import drlink_rule_expiry as rx

    remote = plane_key == "remote"
    state, blacklist = str(enforcement or "enabled").strip().lower(), str(mode or "").lower() == "blacklist"
    act = "blocks" if blacklist else "allows"
    if not enabled:
        lines = ["This rule is disabled, so it has no effect now."]
    elif ends and rx.is_expired(ends):
        lines = ["This rule has expired, so it has no effect now."]
    elif state != "enabled":
        lines = ["This rule %s matching access only while access rules are applied. They are not applied now." % act]
    else:
        lines = ["This rule %s matching access." % act]
    if state in ("disabled", "bypassed"):
        now = ("All connections are allowed and the access rules are ignored" if state == "bypassed" else
               "All remote connections are blocked" if remote else
               "Internet Access is stopped and all outbound access through this Server is blocked")
        lines.append("%s; effective access is %s regardless of this Rule." % (
            now, v24.effective_policy_result(mode, state, enabled, plane=plane_key)))
    else:
        lines += ["Other active rules still apply.",
                  "Access that matches no active rule is %s by default." % ("allowed" if blacklist else "denied")]
    return ["Effect (%s):" % ("Remote Access: who may connect to Remote Services" if remote else
                              "Internet Access: what may go out through this Server")] + ["  " + line for line in lines]


def _access_rule_before(plane: ControlPlane, rule, mode) -> dict:
    import drlink_rule_expiry as rx

    view = plane._rule_view(rule)
    return {
        "Source": ", ".join(view.get("sources") or []) or "-",
        "Destination": ", ".join(view.get("destinations") or []) or "-",
        "Service": v24._rule_service_public_name(plane, rule["id"]) or "-",
        "Enabled": "YES" if rule["enabled"] else "NO",
        "Mode": (mode or "").upper(),
        **({"Expires": rx.format_expiry(_row_expires(rule))} if _expiry_applies(mode) else {}),
    }


def run_access_rule_wizard(plane: ControlPlane, family: str, name: str, *, io=None, target=None) -> int:
    """``target`` is (destination, service) of a new Rule that is about one Remote Service; both are not asked then."""
    import drlink_rule_expiry as rx

    io = io or _io()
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
    expires_choice = ""
    try:
        while True:
            if pol["mode"] is None and session.policy_mode is None:
                if plane_key == "internet" or target:
                    mode = "whitelist"
                    session.policy_mode = mode
                    if target and str(pol.get("enforcement") or "enabled").lower() == "enabled":
                        _emit(io, "No access policy is configured yet. With this first Rule the Server applies access rules in the mode\n"
                                  "WHITELIST: a connection is allowed only when a Rule allows it, for every Managed Host.")
                else:
                    _emit(io, "No access policy is configured yet. The mode applies to all Rules:\n"
                              "  whitelist  Deny by default. Rules define what to allow.\n"
                              "  blacklist  Allow by default. Rules define what to block.")
                    mode = _ask_choice(io, "Policy Mode", ["whitelist", "blacklist"])
                    session.policy_mode = mode
            else:
                mode = session.policy_mode or pol["mode"]
            present = {**session.before, **session.draft}
            source = _select_network_selector(io, plane, session, "Source", default=present.get("Source"))
            if target:
                destination, service = target
                _emit(io, "Destination : %s" % destination)
                _emit(io, "Service     : %s" % service)
            else:
                destination = _select_network_selector(
                    io, plane, session, "Destination", internet_dest=(plane_key == "internet"),
                    default=present.get("Destination"),
                )
                service = _select_service(io, plane, session, default=present.get("Service"))
            enabled = _ask_yes_no(io, "Enabled", default=_enabled_default(session, existing))
            if _expiry_applies(mode):
                expires_choice = _ask_expires(io, previous=expires_choice, stored=_row_expires(existing), existing=bool(existing))
            session.draft = {
                "Source": source,
                "Destination": destination,
                "Service": service,
                "Enabled": "YES" if enabled else "NO",
                "Mode": (mode or "").upper(),
            }
            # One moment for the Review, the question and the write: a duration that is counted anew each time
            # is never what was confirmed a second earlier.
            ends, stored_end = _expiry_after_choice(_row_expires(existing), expires_choice), _row_expires(existing)
            if _expiry_applies(mode):
                # The remaining time of an unchanged end moves on; only another end is a change.
                session.draft["Expires"] = (session.before["Expires"] if ends == stored_end and "Expires" in session.before
                                            else rx.format_expiry(ends))
            reviewed_definitions = v24.review_definitions(plane, [
                ("network", source), ("network", destination), ("service", service)])
            action = _review_menu(
                io,
                session,
                [
                    "Name        : %s" % name,
                    "Source      : %s" % _described(source, network_note(plane, source, session)),
                    "Destination : %s" % _described(destination, network_note(plane, destination, session)),
                    "Service     : %s" % _described(service, service_note(plane, service, session)),
                    "Enabled     : %s" % ("YES" if enabled else "NO"),
                    "",
                ]
                + _rule_effect_lines(plane_key, mode, pol.get("enforcement"), enabled, ends if _expiry_applies(mode) else None)
                + _expiry_review_lines(
                    ends, mode,
                    "set %s-access %s" % (plane_key, name),
                ),
            )
            if action == "cancel":
                sys.stdout.write(_cancel_message())
                return 0
            if action == "edit":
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
                    expires=(ends or "never") if expires_choice else None,
                )

            _wizard_mutate(plane, "set %s %s" % (family, name), "wizard access rule", session, apply_fn,
                           roots=(source, destination, service), io=io, reviewed=reviewed,
                           reviewed_definitions=reviewed_definitions)
            from drlink_v24_cli import _access_rule_activation_result
            return _access_rule_activation_result(plane, family, name)
    except WizardCancelled:
        sys.stdout.write(_cancel_message())
        return 0


def run_ai_access_wizard(plane: ControlPlane, name: Optional[str] = None, *, source_identity=None, io=None) -> int:
    from drlink_ai_access_setup import run_ai_access_wizard as run
    return run(plane, name, source_identity=source_identity, io=io)


def _cloud_mcp_ready(view):
    import drlink_mcp_tls as tls
    return (view.get("frontend_available") and view.get("cloud_compatible")
            and view.get("certificate") in (tls.STATUS_VALID, tls.STATUS_RENEWAL_DUE)
            and str(view.get("url", "")).startswith("https://"))


def _external_ai_connection(plane, name, io, provider, *, offer_rule=True):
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
            settle(io)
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
        settle(io)
        return _ai_identity_action(plane, name, ["deny", pending])
    _ai_identity_action(plane, name, ["approve", pending])
    settle(io)
    _emit(io, "Approval saved. Return to the waiting browser, select Retry and finish the OAuth connection.")
    _emit(io, "Authentication alone does not grant access. Leaving now does not undo the saved approval.")
    while True:
        try:
            choice = _ask_choice(io, "Browser connection", ["Check verification", "Finish later"])
        except WizardCancelled:
            choice = "Finish later"
        settle(io)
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
                if not offer_rule:
                    return 0
                try:
                    if _ask_yes_no(io, "Choose now what it may reach (AI Access)?", default=True):
                        settle(io)
                        return run_ai_access_wizard(plane, None, source_identity=name, io=io)
                except WizardCancelled:
                    _emit(io, "Identity verified. No new access rule was applied.")
                return 0
        _emit(io, "OAuth exchange not verified yet. Finish in the browser and check again.")


def _local_execution_store(role, root=None):
    """(load, persist, error) of the installed role. This Server approves its own accounts; those of a
    Managed Host are approved with ``set managed-host`` and only shown on the host."""
    if role=="server":
        from frp_server_config import load_server_execution_record,persist_server_execution_approval,ConfigError
        return load_server_execution_record,persist_server_execution_approval,ConfigError
    if role=="agent":
        from drlink_v24_runtime import load_agent_execution_record
        def persist(*_args,**_kwargs):   # only a decision of the Server is stored on an Agent
            raise ControlPlaneError("Accounts for AI commands are approved on the Server: sudo drlink set managed-host")
        return load_agent_execution_record,persist,ControlPlaneError
    raise ControlPlaneError("Local execution setup requires one installed Server or Agent role")


def _local_execution_record(plane):
    role=v24.detect_cli_role(plane.root)
    load,_persist,error=_local_execution_store(role,plane.root)
    try:
        return role,load(plane.root)
    except (error,OSError,ValueError) as exc:
        raise ControlPlaneError("Protected local execution approval unavailable") from exc


def _emit_execution_account_roles(io):
    """Keep the three different accounts distinct on every execution screen."""
    _emit(io,"Installer account: ran the installer; it only installs and never grants execution.")
    _emit(io,"Approved accounts: chosen on the DRLink Server, for itself here and for each Managed Host; the only accounts a host can launch.")
    _emit(io,"AI Access allowed accounts: chosen per AI Identity in its Rule; a job needs an account in both lists.")
    _emit(io,"Default is a normal account; root only when both lists name it, in a separate job. DRLink never escalates or retries as another account.")


def _login_accounts() -> list:
    """Ordinary OS accounts of this host with a shell and a home of their own."""
    import pwd
    found = []
    for user in pwd.getpwall():
        if (1000 <= user.pw_uid < 60000 and Path(user.pw_shell or "/bin/sh").name not in ("nologin", "false")
                and user.pw_dir not in ("", "/") and Path(user.pw_dir).is_dir()):
            found.append(user)
    return sorted(found, key=lambda user: user.pw_uid)


def _calling_account():
    """The ordinary account that a person used sudo from; its number has to be the one sudo recorded."""
    name, uid = os.environ.get("SUDO_USER") or "", os.environ.get("SUDO_UID") or ""
    return next((user for user in _login_accounts() if user.pw_name == name and str(user.pw_uid) == uid), None)


def _show_execution_approval(io, current, old, refused):
    _emit(io,"Current approval: "+("approved, but refused now" if refused else "approved" if old else
        "withdrawn" if current else "not configured"))
    if old:
        _emit(io,"Default: "+old["default"]+"; Accounts: "+", ".join(old["accounts"]))
        for name,spec in old["accounts"].items():
            _emit(io,"%s: roots %s; initial directory %s"%(name,":".join(spec["roots"]),spec["cwd"]))
        for name,reason in refused.items():
            _emit(io,"REFUSED "+name+": "+reason+". Review the account, then: system execution configure")


def _execution_settings_advanced(io, before):
    """Every account, root and directory by hand: several accounts, an administrator, other directories."""
    import pwd
    _emit(io,"Choose existing OS accounts explicitly. No AI Access Rule or OS permission is created.")
    _emit(io,"Command execution is not a filesystem sandbox.")
    def valid_names(raw):
        names=raw.split(",")
        if not names or any(not name or name!=name.strip() for name in names) or len(set(names))!=len(names):
            return "Enter unique existing OS account names separated by commas."
        try:
            for name in names:pwd.getpwnam(name)
        except KeyError:return "Account does not exist."
        return None
    accounts=before["accounts"] if before else {}
    _emit(io,"Accounts of this host: "+(", ".join(user.pw_name for user in _login_accounts()) or "none with a home")+", root (administrator)")
    names=_ask_text(io,"Approved existing OS accounts (comma separated)",validate=valid_names,
        default=",".join(accounts) or None).split(",")
    selected=names[0] if len(names)==1 else _ask_choice(io,"Default execution account",names,
        default=before["default"] if before else None)
    settings={}
    for name in names:
        user=pwd.getpwnam(name)
        spec=accounts.get(name) or {}
        while True:
            admin=_ask_yes_no(io,"Explicitly approve administrative execution as "+name+"?",default=False)
            if user.pw_uid!=0 or admin:
                break
            _emit(io,"ERROR: root (UID 0) needs this approval. Answer y, or go back with 0 and leave it out.")
        def valid_roots(raw):
            return None if raw and all(Path(path).is_absolute() and Path(path).is_dir() for path in raw.split(":")) else "Enter existing absolute directories."
        roots=_ask_text(io,"Approved roots for "+name+" (colon separated)",validate=valid_roots,
            default=":".join(spec.get("roots") or [user.pw_dir])).split(":")
        cwd=_ask_text(io,"Default initial directory for "+name,default=spec.get("cwd") or roots[0],
            validate=lambda raw:None if raw and Path(raw).is_absolute() and Path(raw).is_dir() else "Enter an existing absolute directory.")
        settings[name]={"administrative":admin,"roots":roots,"cwd":cwd}
    return selected,settings


def _home_settings(user):
    return user.pw_name,{user.pw_name:{"administrative":False,"roots":[user.pw_dir],"cwd":user.pw_dir}}


def _choose_execution_settings(io, old, *, refused=()):
    """(default, accounts), "withdraw", or None to leave everything as it is."""
    me=_calling_account()
    others=[user for user in _login_accounts() if me is None or user.pw_name!=me.pw_name]
    label="%s \u2014 home %s (the account you signed in with; recommended)"
    options={}
    if old and refused:
        # The account changed after it was approved: the same scope again, with one review.
        options["Approve again as it was: "+", ".join(old["accounts"])]=lambda:(old["default"],{
            name:{key:spec[key] for key in ("administrative","roots","cwd")} for name,spec in old["accounts"].items()})
    if old:
        options["Leave it as it is; AI commands stay refused" if refused else "Keep the present approval"]=lambda:None
    if me is not None and not (old and me.pw_name in old["accounts"]):
        options[label%(me.pw_name,me.pw_dir)]=lambda:_home_settings(me)
    elif me is not None:
        options["Approve %s again, home %s only"%(me.pw_name,me.pw_dir)]=lambda:_home_settings(me)
    if others:
        names={"%s \u2014 home %s"%(user.pw_name,user.pw_dir):user for user in others}
        options["Another existing user"]=lambda:_home_settings(names[_ask_choice(io,"Existing OS account",list(names))])
    options["Advanced (several accounts, an administrator such as root, other directories)"]=(
        lambda:_execution_settings_advanced(io,old))
    if old:
        options["Withdraw the approval"]=lambda:"withdraw"
    else:
        options["Set up later"]=lambda:None
    choice=_ask_choice(io,"Which OS account may AI commands use on this host?",list(options))
    return options[choice]()


def _reviewed_execution_settings(io, chosen, old):
    """The approval that Apply stores, or None after Cancel. Every value can be changed before."""
    from drlink_mcp_full_control import approve_execution_profile,FullControlDenied
    while True:
        selected,settings=chosen
        try:review=approve_execution_profile(selected,settings)
        except FullControlDenied as exc:raise ControlPlaneError(str(exc)) from exc
        session=WizardSession("execution",selected,"create")
        lines=[]
        for name,spec in review["accounts"].items():
            lines+=["Account          : %s%s (UID %s; %s)"%(name," \u2014 default" if name==selected else "",
                        spec["identity"]["uid"],"ADMINISTRATOR, approved explicitly" if spec["administrative"] else "ordinary account"),
                    "  Start directory: "+spec["cwd"],"  File access    : "+", ".join(spec["roots"])+" and below"]
        lines+=["","Effect:","  AI operations that an AI Access Rule allows may run here as %s."%" or ".join(review["accounts"]),
                "  Commands have all rights of that account. The directories limit file access, not what a command can do.",
                "  The approval stays through restarts and updates. A change of the account itself ends it."]
        action=_review_menu(io,session,lines)
        if action=="cancel":
            return None
        if action=="apply":
            return selected,settings,review
        chosen=_execution_settings_advanced(io,{"default":selected,"accounts":settings})


def _local_execution_review(plane,io,action):
    """Shared reviewed local workflow. The public caller owns the TTY/root gate."""
    from drlink_mcp_full_control import approved_accounts,FullControlDenied
    role,current=_local_execution_record(plane)
    _load,persist,store_error=_local_execution_store(role,plane.root)
    generation=current["generation"] if current else None
    old=current["profile"] if current else None
    refused=approved_accounts(old)[1] if old else {}
    if role=="agent":
        return _agent_execution(plane,io,action,current,old,refused)
    _emit(io,"Local execution identity \u2014 "+v24.role_label(role))
    _emit(io,"This approval is for commands on this Server only. Accounts of a Managed Host are approved with: sudo drlink set managed-host")
    if action in ("status","configure"):
        _emit_execution_account_roles(io)
    _show_execution_approval(io,current,old,refused)
    if action=="status":
        _emit(io,"Stored approval only; live OS execution: NOT TESTED")
        return 0
    chosen="withdraw" if action=="withdraw" else _choose_execution_settings(io,old,refused=refused)
    if chosen is None:
        _emit(io,"The present approval stays. No changes were applied." if old else
              "Nothing was approved. AI commands are refused on this host until you run: sudo drlink system execution")
        return 0
    if chosen=="withdraw":
        if not _ask_yes_no(io,"Withdraw local execution approval? Running jobs will be revoked",default=False):
            raise WizardCancelled()
        selected=settings=review=None
    else:
        reviewed=_reviewed_execution_settings(io,chosen,old)
        if reviewed is None:
            raise WizardCancelled()
        selected,settings,review=reviewed
    settle(io)
    try:
        persist(plane.root,expected_generation=generation,default=selected,accounts=settings,
            reviewed_profile=review)
    except (store_error,FullControlDenied,OSError,ValueError) as exc:
        raise ControlPlaneError(str(exc)) from exc
    _emit(io,"Local execution approval "+("withdrawn" if settings is None else "saved")+".")
    if settings is None:
        _emit(io,"AI commands and file operations are refused on this host now. Approve again: sudo drlink system execution")
        return 0
    _emit(io,"AI Access remains separate. Live OS execution: NOT TESTED.")
    _emit(io,"Next: sudo drlink set ai-access")
    return 0


def _agent_execution(plane,io,action,current,old,refused):
    """``system execution`` on a Managed Host: what the Server approved for it, and the stop that only this host can set.

    ``withdraw`` sets that stop and ``configure`` lifts it; neither ever does the other, and without an action nothing is asked.
    """
    from drlink_v24_runtime import local_execution_receipt,set_execution_block
    receipt=local_execution_receipt(plane.root)
    _emit(io,"AI execution on this host \u2014 "+v24.role_label("agent"))
    _emit(io,"The accounts that AI commands may use here are approved on the DRLink Server: sudo drlink set managed-host")
    _emit(io,"An administrator of this host can stop AI commands at any time, and only here that can be lifted again.")
    if action=="status":
        _emit_execution_account_roles(io)
    _show_execution_approval(io,current,old,refused)
    _emit(io,"Blocked on this host: "+("YES" if receipt["blocked"] else "no"))
    if receipt["state"]=="refused":
        _emit(io,"The last approval of the Server could not be carried out: "+receipt["reason"])
    elif receipt["state"]=="unreadable":
        _emit(io,"The record of the Server's decisions on this host cannot be read, so AI commands are refused until it is replaced.")
    elif old and not receipt["serial"]:
        _emit(io,"This approval was made on this host before the Server managed it. It goes on until the Server decides.")
    if action in ("status","overview"):
        _emit(io,"Stored approval only; live OS execution: NOT TESTED")
        if action=="status":
            return 0
        _emit(io,"")
        _emit(io,"Stop AI commands on this host now : sudo drlink system execution withdraw")
        _emit(io,"Lift that stop                    : sudo drlink system execution configure")
        return 0
    if receipt["blocked"]:
        if action=="withdraw":
            if old or receipt["state"]=="unreadable":
                set_execution_block(True,plane.root)     # complete a stop that was interrupted
            _emit(io,"AI commands are blocked on this host already. Lift it: sudo drlink system execution configure")
            return 0
        if not _ask_yes_no(io,"Lift the block? What the Server approved, now or later, applies here again",default=False):
            raise WizardCancelled()
        settle(io)
        set_execution_block(False,plane.root)
        _emit(io,"The block is lifted. The present decision of the Server applies within a minute.")
        return 0
    if action!="withdraw":
        _emit(io,"AI commands are not blocked on this host, so there is nothing to lift. No changes were applied.")
        if not old:
            _emit(io,"Nothing is approved for this host now. Approve an account on the Server: sudo drlink set managed-host")
        return 0
    if not _ask_yes_no(io,"Stop AI commands on this host now? Running ones end, and the Server cannot approve them again until you lift it",default=False):
        raise WizardCancelled()
    settle(io)
    set_execution_block(True,plane.root)
    _emit(io,"AI commands and file operations are refused on this host now. Lift it: sudo drlink system execution configure")
    return 0


def run_local_execution_setup(plane,action=None,io=None):
    """``system execution``: ``None`` is the Wizard at a terminal and the status everywhere else."""
    if action not in (None,"status","configure","withdraw"):
        raise ControlPlaneError("Usage: system execution [status|configure|withdraw]")
    asked=action or "wizard"
    if action is None and v24.detect_cli_role(plane.root)=="agent":
        asked="overview"      # the accounts are approved on the Server; a question here could only be about the stop
    elif action is None and io is None and not wizard_available():
        asked="status"
    # The status asks nothing: a script or a remote shell without a terminal may read it.
    reads=asked in ("status","overview")
    io=io or (_WIZARD_IO or TtyIO() if reads else _io())
    if sys.platform=="darwin":
        _emit(io,"AI commands do not run on macOS hosts in this version, so there is no account to approve. Its other services are not concerned.")
        return 0
    if not reads and (plane.root not in (None,"","/") or os.geteuid()!=0
            or not is_terminal(io) or not sys.stdin.isatty()):
        raise ControlPlaneError("Local execution changes require an interactive administrator on the installed host. No changes were applied.")
    try:
        return rewindable(io,lambda io:_local_execution_review(plane,io,asked))
    except WizardCancelled:
        _emit(io,_cancel_message())
        return 0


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
        raise ControlPlaneError("Exceptions are approved on the Server, and so are accounts: sudo drlink set managed-host")
    if words in ([], ["status"]):
        sys.stdout.write(exceptions.format_review(exceptions.review(plane.conn)))
        return 0
    if len(words) != 2 or words[0] not in ("approve", "withdraw"):
        raise ControlPlaneError("Usage: system execution exception [status | approve HOST | withdraw HOST]")
    io = io or _io()
    if plane.root not in (None, "", "/") or os.geteuid() != 0 or not is_terminal(io) or not sys.stdin.isatty():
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
    settle(io)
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

    def guided(io):
        choice = _ask_choice(io, "MCP Server Settings", ["Configure endpoint, TLS and Server execution", "Diagnostics"])
        if choice == "Diagnostics":
            return dispatch(["system", "diagnostics", "mcp"], root=plane.root, plane=plane)
        return _guided_mcp_configuration(plane, io)
    try:
        return rewindable(_io(), guided)
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        sys.stdout.write(_cancel_message())
        return 0


def run_ai_identity_wizard(plane: ControlPlane, name: str, *, io=None, offer_rule: bool = True) -> int:
    """Manage the existing AI Identity authentication lifecycle."""
    from drlink_control_cli import _ai_identity_action
    from drlink_v24_ai_identity import verify_client_credentials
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
        return _external_ai_connection(plane, name, io, provider, offer_rule=offer_rule)
    except WizardCancelled:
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


def _destination_choice(plane, io, present=None):
    """The host itself or one of the machines that are known by name; nothing to type."""
    present = present or "this-host"
    places = ["this-host"] + [name for name in _remote_service_destination_names(plane) if name != "this-host"]
    return _ask_choice(io, "Destination: where the application runs", places + ([] if present in places else [present]), default=present)


def _choose_origin(plane, io, name, values):
    """On the Server the stored CAs are known: choose instead of typing a reference."""
    from drlink_server_setup import origin_step
    from frp_hostname import WEB_ORIGIN_FIELDS
    service = {"name": name, "application": values["application"], "public_scheme": values["public_scheme"],
               "tls_mode": values["tls_mode"], **{k: values[k] for k in WEB_ORIGIN_FIELDS if values.get(k)}}
    origin_step(plane, io, service)
    values["tls_mode"] = service["tls_mode"]
    for key in WEB_ORIGIN_FIELDS:
        values.pop(key, None)
        if service.get(key):
            values[key] = service[key]


def _web_readiness_lines(plane, name, values, hostname, managed, origin=None):
    """What still keeps the name from answering, beside DNS. ``origin``: what the Server uses for a new service."""
    lines = []
    if managed and hostname != "auto" and values["public_scheme"] == "https" and values["tls_mode"] == "server":
        from drlink_server_setup import certificate_readiness
        text, todo = certificate_readiness(plane, hostname)
        lines.append("Certificate : %s%s" % (text, ". To do: sudo drlink system certificate" if todo else ""))
    if values["application"] == "https" and values["tls_mode"] != "passthrough" and not values.get("origin_trust_ref"):
        if origin and "origin_trust_ref" not in values:
            return lines + ["Application : checked by the Server with its CA for new services, %s%s" % (
                origin.get("origin_trust_ref"), ", name %s" % origin["origin_tls_name"] if origin.get("origin_tls_name") else "")]
        lines.append("Application : NOT READY: its own certificate cannot be checked. Edit: %s" % (
            "Origin Trust" if managed else "TLS Mode passthrough, or Origin Trust with a CA stored on the Server"))
    return lines


_WEB_CHANGE_LABELS = (("public_hostname", "Public DNS name"), ("public_scheme", "Public URL scheme"), ("tls_mode", "TLS Mode"),
                      ("destination", "Destination"), ("service", "Service"), ("application", "Application"),
                      ("desired_enabled", "Enabled"), ("origin_host", "Origin Host"), ("origin_tls_name", "Origin TLS Name"),
                      ("origin_trust_ref", "Origin Trust"))


def _web_change_lines(original, values, shown) -> list[str]:
    """What Apply changes on a service that exists, and what that means for its visitors."""
    def text(key, value):
        return shown if key == "public_hostname" and value != original[key] else ("YES" if value else "NO") if isinstance(
            value, bool) else value or "-"
    changed = [(key, label) for key, label in _WEB_CHANGE_LABELS if original.get(key) != values.get(key)]
    if not changed:
        return ["", "Changes     : none"]
    keys = {key for key, _label in changed}
    lines = ["", "Changes:"] + ["  %-18s: %s -> %s" % (label, text(key, original.get(key)), text(key, values.get(key))) for key, label in changed]
    if "desired_enabled" in keys:
        lines.append("  Visitors          : " + ("the address answers again" if values["desired_enabled"] else
                                                   "the address stops answering and open connections end; it stays reserved"))
    if "public_hostname" in keys:
        if original.get("desired_enabled") and values["desired_enabled"]:
            lines.append("  Visitors          : a name that answers today keeps answering until the new one is verified from outside; then it is\n"
                         "                      withdrawn. A name from an earlier change that was not verified yet is dropped at once")
    if values.get("tls_mode") == "passthrough" and "tls_mode" in keys:
        lines.append("  Visitors          : open connections of this service end, and visitors get the certificate of the application")
    return lines


def _move_publication_to_port(plane, io, client, name):
    import drlink_web_publication as publication
    from drlink_v24_cli import _sync_web
    if client is None:
        _emit(io, "The Server manages this move. On the Server: sudo drlink set managed-host <HOST> remote-service %s move start publication port" % name)
        return 0
    state = publication.move_state(plane, client["id"], name)
    if state is None:
        state = publication.start_move_to_port(plane, client["id"], name)
    while state:
        if state.get("state") == "BOTH":
            _emit(io, "Both the hostname and the Port are open. Finish checks the Port first. Choose which address to keep.")
            choice = _ask_choice(io, "Move to a Port", ["Finish: keep the Port and release the hostname",
                                                         "Cancel: keep the hostname and remove the Port"])
            reviewed = dict(state)
            result = (publication.finish_move(plane, client["id"], name, reviewed=reviewed)
                      if choice.startswith("Finish") else
                      publication.cancel_move(plane, client["id"], name, reviewed=reviewed))
            unconfirmed = _sync_web(plane, reviewed["id"])
            if choice.startswith("Finish"):
                _emit(io, "%s keeps Port %s. Its hostname is withdrawn." % (name, result["port"]))
            else:
                _emit(io, "%s keeps https://%s. %s" % (name, result["hostname"], (
                    "Port %s is released as soon as the Agent has removed it." % result["port"]
                    if result["state"] == "FINISHING" else "No Port was opened.")))
            return 1 if unconfirmed else 0
        _emit(io, "The hostname stays available while the Agent opens the Port. %s" % (state.get("problem") or ""))
        choice = _ask_choice(io, "Publication move", ["Check status", "Retry opening the Port", "Cancel move; keep hostname"])
        reviewed = dict(state)
        if choice == "Cancel move; keep hostname":
            result = publication.cancel_move(plane, client["id"], name, reviewed=reviewed)
            unconfirmed = _sync_web(plane, reviewed["id"])
            _emit(io, "Move cancelled. The hostname remains the published address.")
            return 1 if unconfirmed else 0
        if choice == "Retry opening the Port":
            state = publication.start_move_to_port(plane, client["id"], name)
        else:
            state = publication.move_state(plane, client["id"], name)
        if state is None:
            _emit(io, "No move is pending; the existing hostname remains in place.")
            return 0
    return 0


def _reviewed_web_wizard(plane, io, name, *, client=None, initial=None, new_objects=(), also_shown=None):
    """One shared FQDN review/edit flow. No runtime write before Apply.

    ``also_shown`` are lines about what the caller does after Apply. With them a cancelled Review
    raises ``WizardCancelled``, so that the caller cannot take it for an applied one."""
    from frp_hostname import normalize_requested_hostname, WEB_ORIGIN_FIELDS, WEB_ORIGIN_CLI_FIELDS, normalize_web_origin_fields
    import drlink_mgmt_sync as mgmt
    import drlink_web_names as web_names
    from drlink_v24_cli import _agent_web_running, _connect_pending_web, _print_pending_web, _sync_web
    managed = client is not None
    if managed:
        current = v24.pending_web_managed_record(plane,client["id"],name)
        epoch = v24.current_server_epoch(plane)
        catalog = mgmt.build_catalog_payload(plane,machine_id=client["id"])
        for draft in new_objects:
            if draft.get("kind") == "service-object":
                catalog.setdefault("serviceObjects", []).append({"name": draft["name"], "type": draft["type"],
                    "port": draft["port"], "application": draft.get("application"), "generation": 1,
                    "id": "draft:" + draft["name"]})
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
    if managed and not current and values["application"] == "https":
        _choose_origin(plane, io, name, values)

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
            *_web_readiness_lines(plane, name, values, expected.get("hostname") or values["public_hostname"], managed,
                                  None if managed or current else expected.get("origin_default")),
            *(_web_change_lines(original, values, shown) if current else ()),
            *(also_shown or ()),
        ], offer_move=bool(current))
        if action == "cancel":
            if also_shown is not None:
                raise WizardCancelled()
            sys.stdout.write(_cancel_message())
            return 0
        if action == "move-port":
            return _move_publication_to_port(plane, io, client, name)
        if action == "edit":
            origin_https = values["application"] == "https" and values["tls_mode"] != "passthrough"
            now = {"Enabled": "YES" if values["desired_enabled"] else "NO", "Destination": values["destination"],
                   "Service Object": values["service"], "Hostname": shown, "Application": values["application"],
                   "Public Scheme": values["public_scheme"], "TLS Mode": values["tls_mode"],
                   "Origin Host": values.get("origin_host") or "not set; the public name is used",
                   "Origin TLS Name": (values.get("origin_tls_name") or "not set; the public name is expected") if origin_https
                   else "does not apply; only when this Server checks an HTTPS application",
                   "Origin Trust": (values.get("origin_trust_ref") or "not set") if origin_https
                   else "does not apply; only when this Server checks an HTTPS application"}
            if values["public_scheme"] != "https":
                now["TLS Mode"] = "does not apply; the public scheme is http"
            field = _ask_choice(io,"Change field",["Enabled","Destination","Service Object",
                                "Hostname","Application","Public Scheme","TLS Mode",
                                "Origin Host","Origin TLS Name","Origin Trust"], present=now)
            if field == "Enabled":
                values["desired_enabled"] = _ask_yes_no(io,"Enabled",default=values["desired_enabled"])
            elif field == "Destination":
                values["destination"] = _destination_choice(plane,io,values["destination"])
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
            elif field == "Origin Trust" and managed and values["application"] == "https":
                _choose_origin(plane, io, name, values)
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
            if values.get(key)!=(original.get(key) if current else None):
                fields[WEB_ORIGIN_CLI_FIELDS[key]]=values.get(key) or "none"
        if managed and not current and values["application"] == "https":
            fields.setdefault(WEB_ORIGIN_CLI_FIELDS["origin_trust_ref"], "none")  # decided in this Wizard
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
        try:
            selector = None if new_objects else mgmt.pending_web_selector_review(catalog,values["destination"],values["service"])
            if managed:
                result = v24.change_pending_web_managed(plane,client["id"],name,fields,reviewed=reviewed,
                    selector_review=selector, expected_hostname=expected.get("hostname"), new_objects=new_objects)
            else:
                result = v24.change_pending_web_agent(plane,name,fields,reviewed=reviewed,
                    selector_review=selector, expected_hostname=expected.get("hostname"))
        except ControlPlaneError as exc:
            if not is_terminal(io):
                raise
            # Nothing was stored, and nothing that was entered is lost.
            _emit(io,"ERROR: %s\nNothing was stored. Edit what the error names, or Cancel." % exc)
            seen = None
            continue
        try:
            _sync_web(plane) if managed else _connect_pending_web(plane,result)
            _print_pending_web(result,observed={} if managed else _agent_web_running(plane),
                               **({"edit":"set managed-host %s remote-service" % (client["label"] or client["id"])} if managed else {}))
        except KeyboardInterrupt:
            return _stopped(plane,plane.current_revision(),stored=True)
        return 0


def _remote_service_words(destination, service, enabled, hostname) -> dict:
    """A Remote Service as Before and After of both Wizards (Agent and Server) show it."""
    return {"Destination": destination, "Service": service, "Enabled": "YES" if enabled else "NO", "Public Hostname": hostname or "-"}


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
            _remote_service_words(existing["destination"], existing["service_object"], existing["enabled"], existing["public_hostname"])
            if existing
            else {}
        ),
    )
    hostname_prompted = bool(existing)
    server_write_started = False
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
            shown = _remote_service_words(dest, service, enabled, hostname)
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
            server_write_started = bool(reachable)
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
                new_objects=[{"kind": draft.kind, "name": draft.name, **draft.fields}
                             for draft in _reachable_drafts(session, (dest, service))],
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
    except (KeyboardInterrupt, EOFError):
        if server_write_started:
            sys.stdout.write("Interrupted while saving through the Server. Its Remote Service may have changed; check current state before retrying.\n")
            return 1
        sys.stdout.write(_cancel_message())
        return 0


def run_managed_remote_service_wizard(plane: ControlPlane, host: str, name: str) -> int:
    """Server-side reviewed Remote Service request using existing wizard controls."""
    if not wizard_available():
        raise ControlPlaneError("Interactive Remote Service wizard requires a TTY session.")
    return rewindable(_io(), lambda io: _managed_remote_service(plane, host, name, io))


def _managed_remote_service(plane: ControlPlane, host: str, name: str, io: WizardIO) -> int:
    client = plane.require_client(host)
    name = v24.validate_public_name(name, "Remote Service name")
    existing = v24._managed_remote_service_definition(plane, client["id"], name)
    if v24.pending_web_managed_record(plane,client["id"],name):
        try:
            return _reviewed_web_wizard(plane,io,name,client=client)
        except (WizardCancelled,KeyboardInterrupt,EOFError):
            sys.stdout.write(_cancel_message())
            return 0
    session = WizardSession("remote-service", name, "edit" if existing else "create", before=_remote_service_words(
        existing["destination"], existing["service"], existing["enabled"], existing.get("public_hostname")) if existing else {})
    revision = plane.current_revision()
    requests = plane.conn.execute("SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0]
    try:
        while True:
            session.inline.clear()
            destination = _destination_choice(plane, io, session.draft.get("destination") or (existing or {}).get("destination"))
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
            ], draft=_remote_service_words(destination, service, enabled, hostname),
                offer_web=not existing and not session.inline and _web_object_application(plane,service,agent=False) in ("tcp","http","https"))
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
                    enabled=enabled, expected_definition=existing,
                    new_objects=[{"kind": d.kind, "name": d.name, **d.fields} for d in session.inline], **kwargs)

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


def _stored_names(plane, resource: str) -> list:
    """Names of this kind, without the ones that the product keeps itself."""
    _label, table, scope = v24.NAME_TABLES[resource]
    if resource == "network-object":
        return [row["name"] for row in v24.list_network_objects(plane)
                if row.get("origin") not in ("managed", "managed_endpoint")]
    sql = "SELECT name FROM %s WHERE 1=1%s" % (table, scope)
    if resource == "remote-service":
        sql = ("SELECT name FROM agent_remote_services WHERE delete_pending = 0 UNION "
               "SELECT name FROM agent_object_catalog WHERE kind='pending-web-publication'")
    return [str(row[0]) for row in plane.conn.execute(sql + " ORDER BY name COLLATE NOCASE") if row[0] != "__oauth_unbound__"]


# -- Test / Explain ------------------------------------------------------------------------
class _EmptyCancels(WizardIO):
    """Nothing typed stops a test on every step, and so does 0."""

    def __init__(self, io: WizardIO):
        self.io = io

    def write(self, text: str) -> None:
        self.io.write(text)

    def ask(self, prompt: str = "") -> str:
        answer = self.io.ask(prompt)
        if not answer.strip():
            raise WizardCancelled()
        return answer


def _tested(io, title: str, notes: dict, create: str) -> str:
    if not notes:
        raise ControlPlaneError("There is no %s to test yet. Create one: sudo drlink set %s" % (title, create))
    return _ask_choice(io, title, list(notes), notes=notes)


def _explain_access(plane, io, family) -> list[str]:
    names = [row["name"] for row in v24.list_network_objects(plane)]
    names += [row["name"] for row in plane.conn.execute("SELECT name FROM object_groups ORDER BY name") if row["name"] not in names]
    networks = {name: network_note(plane, name) for name in names}
    # An Internet destination is never a Managed Host, neither alone nor in a group.
    targets = networks if family == "remote-access" else {name: note for name, note in networks.items() if not _internet_destination_problem(
        plane, WizardSession("test", "", "create"), name)}
    services = {name: service_note(plane, name) for name in _supported_service_object_names(plane) + _supported_service_group_names(plane)}
    return ["source", _tested(io, "Source", networks, "network-object"), "destination", _tested(io, "Destination", targets, "network-object"),
            "service", _tested(io, "Service", services, "service-object")]


def _one_path(value: str) -> Optional[str]:
    if "*" in value or not re.match(r"(/|[A-Za-z]:[\\/])", value):
        return "Enter the full path of one file or directory, such as /srv/data/report.txt or C:/Data/report.txt."
    return None


def _explain_ai(plane, io, _family) -> list[str]:
    from drlink_ai_access_setup import _WORDS as words
    from drlink_ai_readiness import managed_hosts
    from drlink_v24_cli import credential_word

    identity = _tested(io, "AI Identity", {row["name"]: credential_word(row) for row in plane.conn.execute(
        "SELECT * FROM ai_principals WHERE name != '__oauth_unbound__' ORDER BY name COLLATE NOCASE")}, "ai-identity")
    _emit(io, "A test is about one concrete target. For a Rule about a group, choose one host of that group.")
    here = "This DRLink Server (%s)" % v24.SERVER_SELF_TARGET
    notes = {here: "", **{name: network_note(plane, name) for name, _client in managed_hosts(plane)}}
    target = _ask_choice(io, "Destination", list(notes), notes=notes, aliases={v24.SERVER_SELF_TARGET: here})
    permissions = dict(words)
    for table, kind in (("permission_objects", "Permission Object"), ("permission_groups", "Permission Group")):
        for row in plane.conn.execute("SELECT name FROM %s ORDER BY name COLLATE NOCASE" % table).fetchall():
            held = v24.expand_permissions(plane, row["name"])
            permissions.setdefault(row["name"], "%s: %s" % (kind, ", ".join(p for p in v24.PERMISSIONS if p in held) or "empty"))
    permission = _ask_choice(io, "Permission", list(permissions), notes=permissions)
    asked = ["source", identity, "destination", v24.SERVER_SELF_TARGET if target == here else target, "permission", permission]
    if v24.permission_includes_file_capability(plane, permission):
        _emit(io, "File access is decided for a path.")
        asked += ["path", _ask_text(io, "Path on %s" % ("this Server" if target == here else target), validate=_one_path)]
    return asked


def run_policy_test_wizard(plane, family: str, io: Optional[WizardIO] = None) -> int:
    """``test <policy>`` without values at a terminal: they are chosen, and the one-line command answers."""
    from drlink_v24_cli import handle_test

    ask = _explain_ai if family == "ai-access" else _explain_access
    try:
        words = [family, *ask(plane, _EmptyCancels(io or _io()), family)]
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        sys.stdout.write("Cancelled. Nothing was tested.\n")
        return 0
    sys.stdout.write("\nThe same in one line: drlink %s\n\n" % shlex.join(["test", *words]))
    return handle_test(plane, words)


def _name_step(plane, io: WizardIO, resource: str) -> str:
    """Change something that exists, or name something new."""
    label = v24.NAME_TABLES[resource][0]
    names = _stored_names(plane, resource)
    if names:
        choice = _ask_choice(io, "Which %s?" % label, names, allow_create=[("new", "+ Create a new one")])
        if choice != "+create:new":
            return choice

    def validate_name(value):
        try:
            v24.validate_public_name(value)
        except ControlPlaneError as exc:
            return str(exc)
        if resource in ("remote-access", "internet-access") and value.casefold() in v24.RESERVED_TOKENS:
            return "This word stands for the policy itself. Enter another name."
        if value.casefold() in {name.casefold() for name in names}:
            return "%s exists already. Enter another name, or 0 to go back and choose it." % value
        return None
    return _ask_text(io, "%s name" % label, validate=validate_name)


def choose_existing(plane, resource: str) -> Optional[str]:
    """The name that a deletion without one is about; None when there is nothing or the person stops."""
    return choose_to_delete(v24.NAME_TABLES[resource][0], _stored_names(plane, resource))


def choose_to_delete(label: str, names: list) -> Optional[str]:
    if not names:
        sys.stdout.write("There is no %s to delete.\n" % label)
        return None
    try:
        return _ask_choice(_io(), "Delete which %s?" % label, names)
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        sys.stdout.write(_cancel_message())
        return None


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

    def guided(io):
        if resource == "ai-access":
            return fn(plane, name, io=io)
        if resource == "ai-identity":
            if name is None:
                _emit(io, "AI Identity is authentication only; create a separate AI Access Rule to grant access.")
            return fn(plane, name or _name_step(plane, io, resource), io=io)
        return fn(plane, name or _name_step(plane, io, resource))

    try:
        return rewindable(_io(), guided)
    except (WizardCancelled, KeyboardInterrupt, EOFError):
        return _stopped(plane, revision)

#!/usr/bin/env python3
"""Public CLI for the 3.0 operations that must work without the optional Web.

Each command calls the Core service the Web calls: the same Change Plan, impact,
confirmation and audit. Nothing is decided here.
"""
from __future__ import annotations

import re
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from drlink_control_db import ControlPlaneError

ACTOR = "cli:local-admin"
PLANES = ("remote", "internet", "ai")
SHOW = frozenset(
    {
        "temporary-access",
        "emergency-cutoffs",
        "live-access",
        "service-accounts",
        "webhooks",
        "policy-tests",
    }
)
SET = frozenset({"temporary-access", "emergency-cutoff", "service-account", "webhook", "policy-test"})
UNSET = frozenset({"temporary-access", "emergency-cutoff", "service-account", "policy-test"})
TEST = frozenset({"connection", "policy-tests"})
RESOURCES = SHOW | SET | UNSET

USAGE = {
    "temporary-access": (
        "show temporary-access\n"
        "set temporary-access <remote|internet|ai> <RULE> for <N>m|h|d\n"
        "set temporary-access <remote|internet|ai> <RULE> until <ISO-8601>\n"
        "unset temporary-access <remote|internet|ai> <RULE>      the rule stays, without an end"
    ),
    "emergency-cutoff": (
        "show emergency-cutoffs\n"
        "set emergency-cutoff <remote|internet|ai> all [reason <TEXT>]\n"
        "set emergency-cutoff remote remote-service <ID> [reason <TEXT>]\n"
        "set emergency-cutoff internet managed-host <HOST> [reason <TEXT>]\n"
        "set emergency-cutoff ai ai-identity <NAME> [reason <TEXT>]\n"
        "unset emergency-cutoff <the same scope>"
    ),
    "live-access": "show live-access <remote|internet|ai>",
    "service-account": (
        "show service-accounts\n"
        "set service-account <NAME> permissions <P[,P]> [expires <ISO-8601>]\n"
        "set service-account <NAME> rotate\n"
        "unset service-account <NAME>"
    ),
    "webhook": (
        "show webhooks\n"
        "set webhook <NAME> url <HTTPS-URL> events <EVENT[,EVENT]>\n"
        "set webhook <NAME> enabled|disabled|rotate|test"
    ),
    "policy-test": (
        "show policy-tests\n"
        "set policy-test <NAME> plane <remote|internet|ai> source <S> destination <D>\n"
        "    service <V> | permission <P> [path <PATH>]  expect allow|deny [optional]\n"
        "unset policy-test <NAME>\n"
        "test policy-tests"
    ),
    "connection": (
        "test connection <remote|internet> source <S> destination <D> service <V>\n"
        "test connection ai source <IDENTITY> destination <HOST> permission <P>"
    ),
}
for _alias, _name in (
    ("emergency-cutoffs", "emergency-cutoff"),
    ("service-accounts", "service-account"),
    ("webhooks", "webhook"),
    ("policy-tests", "policy-test"),
):
    USAGE[_alias] = USAGE[_name]


def _usage(resource: str) -> ControlPlaneError:
    return ControlPlaneError("Usage:\n  " + USAGE[resource].replace("\n", "\n  "))


def _out(text: str) -> None:
    sys.stdout.write(text + "\n")


def _table(header: tuple[str, ...], rows: list[tuple[Any, ...]]) -> None:
    cells = [tuple("-" if item in (None, "") else str(item) for item in row) for row in rows]
    widths = [max(len(row[index]) for row in [header, *cells]) for index in range(len(header))]
    for row in [header, *cells]:
        _out("  ".join(item.ljust(width) for item, width in zip(row, widths)).rstrip())


def _confirmed(warning: str, typed: str = "") -> bool:
    """Ask once. DRLINK_CONFIRM=yes answers for automation, as for other changes."""
    from drlink_control_cli import _stdin_is_interactive
    from drlink_control_plane import _confirm_requested

    _out(warning)
    if _confirm_requested(None):
        return True
    if not _stdin_is_interactive():
        _out("Confirmation is needed. Run it in a terminal, or set DRLINK_CONFIRM=yes.")
        _out("No changes were applied.")
        return False
    prompt = "Type %s to continue: " % typed if typed else "Continue? [y/N]: "
    try:
        answer = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if (answer == typed) if typed else answer.lower() in ("y", "yes"):
        return True
    _out("Cancelled.\nNo changes were applied.")
    return False


def _plane(value: str, resource: str) -> str:
    family = str(value).lower()
    if family not in PLANES:
        raise _usage(resource)
    return family


def _options(tokens: list[str], allowed: set[str], resource: str) -> dict[str, str]:
    """Read ``name value`` pairs; anything else is an error, never a guess."""
    out: dict[str, str] = {}
    index = 0
    while index < len(tokens):
        name = str(tokens[index]).lower()
        if name not in allowed or name in out or index + 1 >= len(tokens):
            raise _usage(resource)
        out[name] = str(tokens[index + 1])
        index += 2
    return out


# -- Temporary Access -------------------------------------------------------


def _until(tokens: list[str]) -> str:
    if len(tokens) == 2 and tokens[0].lower() == "until":
        return tokens[1]
    if len(tokens) == 2 and tokens[0].lower() == "for":
        match = re.fullmatch(r"([1-9][0-9]{0,4})([mhd])", tokens[1].lower())
        if match:
            unit = {"m": "minutes", "h": "hours", "d": "days"}[match.group(2)]
            moment = datetime.now(timezone.utc) + timedelta(**{unit: int(match.group(1))})
            return moment.isoformat(timespec="seconds").replace("+00:00", "Z")
    raise _usage("temporary-access")


def _show_temporary_access(plane: Any) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    rows = [
        (row["plane"], row["name"], row["expires_at"],
         "disabled" if not row["enabled"] else "ENDED" if row["expires_at"] <= now else "ACTIVE")
        for row in plane.conn.execute(
            "SELECT plane, name, enabled, expires_at FROM policy_rules WHERE COALESCE(expires_at, '') <> '' "
            "UNION ALL SELECT 'ai', name, enabled, expires_at FROM ai_policy_rules "
            "WHERE COALESCE(expires_at, '') <> '' ORDER BY 4, 1, 2"
        )
    ]
    if not rows:
        _out("No rule has an end time.")
        return 0
    _table(("ACCESS", "RULE", "ENDS", "STATE"), rows)
    _out("\nAn ended rule allows no new access. Connections that are already open are not closed.")
    return 0


def _change_temporary_access(plane: Any, rest: list[str], *, clear: bool) -> int:
    from drlink_management_change import CONFIRM_CHANGE, ManagementChangeService

    if len(rest) != (3 if clear else 5):
        raise _usage("temporary-access")
    family, rule = _plane(rest[1], "temporary-access"), rest[2]
    expires = None if clear else _until(rest[3:])
    with ManagementChangeService(plane.root) as service:
        plan = service.preview_temporary_access(
            actor_id=ACTOR, plane=family, rule=rule,
            operation="clear" if clear else "set", expires_at=expires,
        )
        after = plan["desired_expires_at"] or "no end"
        if plan["no_change"]:
            _out("No change: %s rule %s already has %s." % (family, rule, after))
            return 0
        impact = plan["impact"]
        lines = [
            "%s rule: %s" % (family.capitalize(), rule),
            "Ends: %s -> %s" % (plan["current_expires_at"] or "no end", after),
            "Effect: %s"
            % (
                "gives access that is not there now" if impact.get("access_broadened")
                else "takes access away" if impact.get("access_narrowed")
                else "no decision changes now"
            ),
        ]
        if impact.get("required_policy_test_failures"):
            lines.append("Required policy tests that would fail: %d" % impact["required_policy_test_failures"])
        if not _confirmed("\n".join(lines)):
            return 1
        result = service.apply_temporary_access(
            actor_id=ACTOR, change_plan_id=plan["change_plan_id"], confirmation=CONFIRM_CHANGE
        )
    _out("Temporary Access %s: %s ends %s (revision %s)." % (
        "cleared" if clear else "set", rule, after, result.get("revision")))
    return 0


# -- Emergency New-Access Cutoff -------------------------------------------


def _show_cutoffs(plane: Any) -> int:
    from drlink_management_service import ManagementQueryService

    with ManagementQueryService(plane.root) as service:
        summary = service.active_cutoff_summary()
    if not summary["items"]:
        _out("No Emergency Cutoff is active.")
        return 0
    _table(
        ("ACCESS", "SCOPE", "RESOURCE", "SINCE", "REASON"),
        [
            (row["plane"], "all" if row["scope_kind"] == "plane" else row["scope_kind"],
             row["scope_ref"], row["updated_at"], row["reason"])
            for row in summary["items"]
        ],
    )
    if summary["count"] > len(summary["items"]):
        _out("%d more are active." % (summary["count"] - len(summary["items"])))
    _out("\nNew access in these scopes is denied. Open connections are not closed.")
    return 0


def _change_cutoff(plane: Any, rest: list[str], *, clear: bool) -> int:
    from drlink_management_change import CONFIRM_CUTOFF, ManagementChangeService

    if len(rest) < 3:
        raise _usage("emergency-cutoff")
    family, kind, tail = _plane(rest[1], "emergency-cutoff"), rest[2].lower(), list(rest[3:])
    ref = None
    if kind == "all":
        kind = "plane"
    else:
        if not tail:
            raise _usage("emergency-cutoff")
        ref = tail.pop(0)
    reason = ""
    if tail and not clear and tail[0].lower() == "reason" and len(tail) > 1:
        reason, tail = " ".join(tail[1:]), []
    if tail:
        raise _usage("emergency-cutoff")
    with ManagementChangeService(plane.root) as service:
        plan = service.preview_emergency_cutoff(
            actor_id=ACTOR, plane=family, scope_kind=kind, scope_ref=ref,
            operation="clear" if clear else "apply", reason=reason,
        )
        if plan["no_change"]:
            _out("No change: the cutoff is already %s." % ("off" if clear else "on"))
            return 0
        if not _confirmed(
            plan["impact"]["warning"] + "\nOpen connections are not closed.", CONFIRM_CUTOFF
        ):
            return 1
        result = service.apply_emergency_cutoff(
            actor_id=ACTOR, change_plan_id=plan["change_plan_id"], confirmation=CONFIRM_CUTOFF,
            expected_operation="clear" if clear else "apply",
        )
    scope = "all" if kind == "plane" else "%s %s" % (kind, plan["scope_display"])
    _out("Emergency Cutoff %s: %s %s (revision %s)." % (
        "cleared" if clear else "on", family, scope, result.get("revision")))
    return 0


# -- Live Access and Connection Diagnosis ----------------------------------


def _show_live(plane: Any, rest: list[str]) -> int:
    from drlink_management_service import ManagementQueryService

    if len(rest) != 2:
        raise _usage("live-access")
    family = _plane(rest[1], "live-access")
    with ManagementQueryService(plane.root) as service:
        view = service.live_access(plane=family, limit=50)
    _out("Accuracy : %s" % view["fidelity"])
    _out("Active   : %s" % ("UNKNOWN" if view["active_count"] is None else view["active_count"]))
    if view.get("reason"):
        _out("Reason   : %s" % view["reason"])
    rows = [
        (
            item.get("started_at"),
            item.get("ai_identity") or item.get("source_ip"),
            item.get("endpoint") or item.get("hostname") or item.get("relay_name"),
            item.get("capability") or item.get("destination_port") or item.get("port"),
            item.get("status"),
        )
        for item in view["observations"]
    ]
    if rows:
        _out("")
        _table(("STARTED", "FROM", "TO", "WHAT", "STATUS"), rows)
    if view.get("next_cursor"):
        _out("Only the newest 50 are shown.")
    return 0


def _test_connection(plane: Any, rest: list[str]) -> int:
    from drlink_management_service import ManagementQueryService

    if len(rest) < 2:
        raise _usage("connection")
    family = _plane(rest[1], "connection")
    selector = "permission" if family == "ai" else "service"
    options = _options(rest[2:], {"source", "destination", selector}, "connection")
    if set(options) != {"source", "destination", selector}:
        raise _usage("connection")
    with ManagementQueryService(plane.root) as service:
        view = service.connection_diagnosis(plane=family, **options)
    _table(
        ("CHECK", "STATE", "WHAT IT SHOWS"),
        [(row["layer"].replace("_", " "), row["status"], row["summary"]) for row in view["layers"]],
    )
    failed = [row["layer"].replace("_", " ") for row in view["layers"] if row["status"] == "FAILED"]
    unknown = [row["layer"].replace("_", " ") for row in view["layers"] if row["status"] == "UNKNOWN"]
    _out("")
    if failed:
        _out("Blocked by: %s" % ", ".join(failed))
    elif unknown:
        _out("Nothing known blocks it. Not checked: %s" % ", ".join(unknown))
    else:
        _out("Nothing known blocks it.")
    _out("This reads recorded state. It opens no connection.")
    return 1 if failed else 0


# -- Service Accounts -------------------------------------------------------


def _by_name(items: list[dict[str, Any]], name: str, label: str) -> dict[str, Any]:
    found = [row for row in items if row["name"].casefold() == name.casefold()]
    if len(found) != 1:
        raise ControlPlaneError(
            "%s '%s' %s.\n\nNo changes were applied."
            % (label, name, "is not a unique name" if found else "was not found")
        )
    return found[0]


def _show_service_accounts(plane: Any) -> int:
    from drlink_service_accounts import ServiceAccountStore

    with ServiceAccountStore(plane.root) as store:
        rows = store.list_accounts()["items"]
    if not rows:
        _out("No Service Accounts.")
        return 0
    _table(
        ("NAME", "STATE", "EXPIRES", "PERMISSIONS"),
        [
            (row["name"], "ACTIVE" if row["enabled"] else "REVOKED", row["expires_at"] or "never",
             ", ".join(row["permissions"]))
            for row in rows
        ],
    )
    return 0


def _show_secret(label: str, value: str) -> None:
    _out("%s: %s" % (label, value))
    _out("Store it now. It is not shown again.")


def _set_service_account(plane: Any, rest: list[str]) -> int:
    from drlink_service_accounts import ServiceAccountStore

    if len(rest) < 3:
        raise _usage("service-account")
    name = rest[1]
    with ServiceAccountStore(plane.root) as store:
        if rest[2].lower() == "rotate" and len(rest) == 3:
            account = _by_name(store.list_accounts()["items"], name, "Service Account")
            if not _confirmed("The current credential of %s stops working at once." % account["name"]):
                return 1
            result = store.rotate(account["id"], actor_id=ACTOR)
            _out("Service Account credential replaced: %s" % account["name"])
            _show_secret("Credential", result["credential"])
            return 0
        options = _options(rest[2:], {"permissions", "expires"}, "service-account")
        if "permissions" not in options:
            raise _usage("service-account")
        result = store.create(
            name, options["permissions"].split(","), options.get("expires", ""), actor_id=ACTOR
        )
    _out("Service Account created: %s" % result["name"])
    _out("Permissions: %s" % ", ".join(result["permissions"]))
    _show_secret("Credential", result["credential"])
    return 0


def _unset_service_account(plane: Any, rest: list[str]) -> int:
    from drlink_service_accounts import ServiceAccountStore

    if len(rest) != 2:
        raise _usage("service-account")
    with ServiceAccountStore(plane.root) as store:
        account = _by_name(store.list_accounts()["items"], rest[1], "Service Account")
        if not _confirmed("Revoke %s? Its credential stops working and cannot be restored." % account["name"]):
            return 1
        store.revoke(account["id"], actor_id=ACTOR)
    _out("Service Account revoked: %s" % account["name"])
    return 0


# -- Webhooks ---------------------------------------------------------------


def _show_webhooks(plane: Any) -> int:
    from drlink_webhooks import WebhookStore

    with WebhookStore(plane.root) as store:
        rows = store.list_webhooks()["items"]
    if not rows:
        _out("No Webhooks.")
        return 0
    _table(
        ("NAME", "STATE", "LAST DELIVERED", "LAST FAILURE", "WAITING", "EVENTS", "URL"),
        [
            (row["name"], "ENABLED" if row["enabled"] else "DISABLED", row["last_success_at"],
             row["last_failure_at"], row["delivery_counts"].get("PENDING", 0),
             ",".join(row["event_classes"]), row["url"])
            for row in rows
        ],
    )
    return 0


def _set_webhook(plane: Any, rest: list[str]) -> int:
    from drlink_webhooks import WebhookStore

    if len(rest) < 3:
        raise _usage("webhook")
    name, action = rest[1], rest[2].lower()
    with WebhookStore(plane.root) as store:
        items = store.list_webhooks()["items"]
        if len(rest) == 3 and action in ("enabled", "disabled", "rotate", "test"):
            hook = _by_name(items, name, "Webhook")
            if action == "enabled":
                store.enable(hook["id"], actor_id=ACTOR)
                _out("Webhook enabled: %s. Events from while it was off are not sent." % hook["name"])
            elif action == "disabled":
                store.disable(hook["id"], actor_id=ACTOR)
                _out("Webhook disabled: %s. Waiting deliveries were dropped." % hook["name"])
            elif action == "test":
                result = store.test_delivery(hook["id"], actor_id=ACTOR)
                _out("Test event queued: %s. See the result in: show webhooks" % result["event_id"])
            else:
                if not _confirmed("The receiver of %s must switch to the new signing secret." % hook["name"]):
                    return 1
                result = store.rotate_secret(hook["id"], actor_id=ACTOR)
                _out("Webhook signing secret replaced: %s" % hook["name"])
                _show_secret("Signing secret", result["secret"])
            return 0
        options = _options(rest[2:], {"url", "events"}, "webhook")
        if set(options) != {"url", "events"}:
            raise _usage("webhook")
        if any(row["name"].casefold() == name.casefold() for row in items):
            raise ControlPlaneError("Webhook '%s' already exists.\n\nNo changes were applied." % name)
        result = store.create(name, options["url"], options["events"].split(","), actor_id=ACTOR)
    _out("Webhook created: %s" % name)
    _show_secret("Signing secret", result["secret"])
    return 0


# -- Saved policy tests -----------------------------------------------------


def _show_policy_tests(plane: Any) -> int:
    from drlink_policy_safety import PolicySafetyService

    with PolicySafetyService.open_read_only(plane.root) as service:
        rows = service.list_tests()["items"]
    if not rows:
        _out("No saved policy tests.")
        return 0
    _table(
        ("NAME", "ACCESS", "SOURCE", "DESTINATION", "SERVICE / PERMISSION", "EXPECT", "REQUIRED"),
        [
            (row["name"], row["plane"], row["source"], row["destination"],
             row["service"] or row["permission"], row["expected"], "yes" if row["required"] else "no")
            for row in rows
        ],
    )
    return 0


def _run_policy_tests(plane: Any, rest: list[str]) -> int:
    from drlink_policy_safety import PolicySafetyService

    if len(rest) != 1:
        raise _usage("policy-test")
    with PolicySafetyService.open_read_only(plane.root) as service:
        result = service.run_tests()
    if not result["count"]:
        _out("No saved policy tests.")
        return 0
    _table(
        ("RESULT", "NAME", "EXPECTED", "GOT", "REQUIRED"),
        [
            ("PASS" if row["ok"] else "FAIL", row["name"], row["expected"], row["got"],
             "yes" if row["required"] else "no")
            for row in result["items"]
        ],
    )
    _out("\n%d passed, %d failed." % (result["passed"], result["failed"]))
    return 1 if result["failed"] else 0


def _apply_policy_test(plane: Any, operation: str, definition: dict[str, Any], done: str) -> int:
    from drlink_policy_safety import PolicySafetyService

    with PolicySafetyService(plane.root) as service:
        plan = service.preview_definition(actor_id=ACTOR, operation=operation, definition=definition)
        if plan.get("no_change"):
            _out("No change: %s" % definition["name"])
            return 0
        impact = plan["impact"]
        if impact.get("requires_confirmation") and not _confirmed(str(impact.get("warning") or "")):
            return 1
        service.apply_definition(
            actor_id=ACTOR, change_plan_id=plan["change_plan_id"],
            confirmation=plan["confirmation_class"],
        )
    _out("%s: %s" % (done, definition["name"]))
    return 0


def _set_policy_test(plane: Any, rest: list[str]) -> int:
    if len(rest) < 3:
        raise _usage("policy-test")
    tokens = list(rest[2:])
    required = True
    if tokens[-1].lower() == "optional":
        required = False
        tokens.pop()
    options = _options(
        tokens, {"plane", "source", "destination", "service", "permission", "path", "expect"}, "policy-test"
    )
    if not {"plane", "source", "destination", "expect"} <= set(options):
        raise _usage("policy-test")
    definition = {**options, "name": rest[1], "expected": options["expect"], "required": required}
    del definition["expect"]
    return _apply_policy_test(plane, "set", definition, "Policy test saved")


# -- dispatch ---------------------------------------------------------------


def show(plane: Any, rest: list[str]) -> Optional[int]:
    resource = rest[0]
    if resource == "live-access":
        return _show_live(plane, rest)
    if resource not in SHOW:
        return None
    if len(rest) != 1:
        raise _usage(resource)
    return {
        "temporary-access": _show_temporary_access,
        "emergency-cutoffs": _show_cutoffs,
        "service-accounts": _show_service_accounts,
        "webhooks": _show_webhooks,
        "policy-tests": _show_policy_tests,
    }[resource](plane)


def set_(plane: Any, rest: list[str]) -> Optional[int]:
    resource = rest[0]
    if resource == "temporary-access":
        return _change_temporary_access(plane, rest, clear=False)
    if resource == "emergency-cutoff":
        return _change_cutoff(plane, rest, clear=False)
    if resource == "service-account":
        return _set_service_account(plane, rest)
    if resource == "webhook":
        return _set_webhook(plane, rest)
    if resource == "policy-test":
        return _set_policy_test(plane, rest)
    return None


def unset(plane: Any, rest: list[str]) -> Optional[int]:
    resource = rest[0]
    if resource == "temporary-access":
        return _change_temporary_access(plane, rest, clear=True)
    if resource == "emergency-cutoff":
        return _change_cutoff(plane, rest, clear=True)
    if resource == "service-account":
        return _unset_service_account(plane, rest)
    if resource == "policy-test":
        if len(rest) != 2:
            raise _usage("policy-test")
        return _apply_policy_test(plane, "delete", {"name": rest[1]}, "Policy test deleted")
    return None


def test(plane: Any, rest: list[str]) -> Optional[int]:
    if rest[0] == "connection":
        return _test_connection(plane, rest)
    if rest[0] == "policy-tests":
        return _run_policy_tests(plane, rest)
    return None

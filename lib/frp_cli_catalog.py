#!/usr/bin/env python3
"""Canonical Data Relay Link CLI command catalog (CLI-011).

Single source of truth for the final public ``drlink`` grammar:

    show | set | unset | test | system | menu | help | exit

Root help, ``help <topic>``, context ``?``, Tab discovery, and the guided
menu are all derived from :data:`PUBLIC_COMMANDS` / :data:`COMMANDS`.

Public UX never advertises GNU-style ``--options`` or backend ``frp-*``
tool names. Obsolete development-era aliases are rejected by the grammar
rather than silently translated; :data:`HIDDEN_COMPAT_ALIASES` must stay empty.
"""
from __future__ import annotations

# --- completion provider names -------------------------------------------
# Resolved by the caller against the live read-only inventory payload.
C_CLIENT = "clients"
C_GROUP = "groups"
C_LOCAL_SERVICE = "local-services"
C_CLIENT_SERVICE = "client-services"
C_PROFILE = "service-profiles"
C_EGRESS = "egress-profiles"
C_ACCESS_LIST = "access-lists"
C_PATH = "path"
C_OBJECT = "objects"
C_OBJECT_GROUP = "object-groups"
C_CLIENT_GROUP = "client-groups"
C_ENDPOINT = "managed-endpoints"
C_REMOTE_RULE = "remote-access-rules"
C_INTERNET_RULE = "internet-access-rules"
C_RA_SOURCE = "remote-access-sources"
C_RA_DEST = "remote-access-destinations"
C_IA_SOURCE = "internet-access-sources"
C_IA_DEST = "internet-access-destinations"
C_PRESET = "service-presets"
C_FIXED_TCP = "fixed-tcp"
C_AI_PRINCIPAL = "ai-principals"
C_AI_RULE = "ai-access-rules"
C_NONE = None

CLIENT_PROPS = ("label", "note", "tag")
SERVER_SETTINGS = (
    "public-hostname",
    "bootstrap-hostname",
)
GROUP_PROPS = ("name", "description")
SERVICE_PROPS = (
    "target-host",
    "target-port",
    "name",
    "health-type",
    "health-timeout",
    "health-interval",
    "health-max-failed",
    "health-path",
)
PROFILE_PROPS = (
    "name",
    "description",
    "preset",
    "target-host",
    "target-port",
    "health-type",
    "health-timeout",
    "health-interval",
    "health-max-failed",
    "health-path",
)
CLIENT_VIEWS = ("services", "tags", "groups")


def _arg(name, complete=C_NONE, required=True):
    return {"name": name, "complete": complete, "required": bool(required)}


# Lightweight operator risk / confirmation vocabulary (not a policy engine).
RISK_LEVELS = frozenset(
    {"none", "metadata", "outage", "irreversible", "security_widening", "security_change"}
)
CONFIRMATION_MODES = frozenset({"none", "y_n", "conditional_y_n", "typed_token", "yes_flag"})


def _flag(
    name,
    arity=1,
    choices=(),
    hidden=False,
    required=False,
    description="",
    metavar="",
    examples=(),
    effect="",
    risk="",
    type="",
    unit="",
    default="",
    platform="",
    role="",
    maximum="",
):
    """Describe one option flag.

    ``arity`` is ``0`` for boolean switches (no value) and ``1`` for flags that
    consume the next token as a value (AUDIT-014).
    """
    risk_text = str(risk or "")
    if risk_text and risk_text not in RISK_LEVELS:
        raise ValueError("unknown flag risk: %s" % risk_text)
    out = {
        "name": str(name),
        "arity": 0 if int(arity) == 0 else 1,
        "choices": tuple(choices) if choices else (),
        "hidden": bool(hidden),
        "required": bool(required),
        "description": str(description or ""),
        "metavar": str(metavar or ""),
        "examples": tuple(examples) if examples else (),
        "effect": str(effect or ""),
        "risk": risk_text,
    }
    if type:
        out["type"] = str(type)
    if unit:
        out["unit"] = str(unit)
    if default != "":
        out["default"] = default
    if maximum != "":
        out["maximum"] = maximum
    if platform:
        out["platform"] = str(platform)
    if role:
        out["role"] = str(role)
    return out


ENROLL_FLAGS = (
    _flag(
        "--one-line",
        arity=0,
        description="Print a one-line zero-touch client install command",
        effect="Emits installer/bootstrap output instead of interactive manual steps",
        risk="metadata",
    ),
    _flag(
        "--ssh",
        arity=0,
        description="Seed an SSH convenience service (127.0.0.1:22)",
        effect="Requires --one-line; mutually exclusive with --rdp and --services-file",
        risk="metadata",
        platform="linux",
    ),
    _flag(
        "--ssh-port",
        arity=1,
        metavar="PORT",
        description="Local SSH listen port (default 22)",
        type="integer",
        unit="port",
        default=22,
        risk="metadata",
    ),
    _flag(
        "--ttl",
        arity=1,
        metavar="DURATION|SECONDS",
        description=(
            "Enrollment lifetime as duration (30m|1h|4h|1d) or raw seconds "
            "(maximum 30d / 2592000 seconds)"
        ),
        examples=("4h", "600"),
        default=600,
        maximum=2592000,
        effect="Credential expires automatically after TTL",
        risk="metadata",
        type="duration",
        unit="s|m|h|d|seconds",
        role="enrollment",
    ),
    _flag("--note", arity=1, metavar="TEXT", description="Operator note", risk="metadata"),
    _flag(
        "--label",
        arity=1,
        metavar="NAME",
        hidden=True,
        description="Alias for --client-name",
        risk="metadata",
    ),
    _flag(
        "--client-name",
        arity=1,
        metavar="NAME",
        description="Administrator label seeded at enrollment",
        effect="Display metadata only; does not replace client hostname",
        risk="metadata",
    ),
    _flag(
        "--services-file",
        arity=1,
        metavar="PATH",
        description="JSON service list (same schema as FRP_SERVICES_JSON)",
        effect="Requires --one-line; mutually exclusive with --ssh and --rdp",
        risk="metadata",
        type="path",
    ),
    _flag(
        "--platform",
        arity=1,
        choices=("linux", "windows"),
        default="linux",
        description="Client platform for the one-line installer command",
        effect="Windows uses qualified Server-local Agent artifacts",
        risk="metadata",
        type="enum",
    ),
    _flag(
        "--rdp",
        arity=0,
        description="Windows RDP convenience service (127.0.0.1:3389)",
        effect="Requires --one-line and --platform windows",
        risk="metadata",
        platform="windows",
    ),
    _flag(
        "--rdp-port",
        arity=1,
        metavar="PORT",
        description="Local RDP listen port (default 3389)",
        effect="Requires --rdp",
        type="integer",
        unit="port",
        default=3389,
        risk="metadata",
        platform="windows",
    ),
)
BULK_FLAGS = (
    "--count",
    "--csv",
    "--label-prefix",
    "--note",
    _flag(
        "--ttl",
        arity=1,
        hidden=True,
        metavar="30m|1h|4h|24h",
        description="Zero-Touch bulk enrollment lifetime (default 1h, maximum 24h / 86400 seconds)",
        examples=("30m", "1h", "4h", "24h"),
        effect="Every ticket in the batch expires automatically after the TTL",
        risk="metadata",
        type="duration",
        unit="s|m|h|d|seconds",
        default=3600,
        maximum=86400,
        role="zero-touch",
    ),
)
PROFILE_CREATE_FLAGS = (
    "--preset",
    "--target-host",
    "--target-port",
    "--description",
    "--health-type",
    "--health-timeout",
    "--health-interval",
    "--health-max-failed",
    "--health-path",
)
SERVICE_ADD_FLAGS = (
    "--profile",
    "--preset",
    "--id",
    "--name",
    "--target-host",
    "--target-port",
)

# --- root actions ---------------------------------------------------------
# (name, roles, category, summary)
# Categories are display-only groupings for help/menu discoverability.
ROOTS = (
    ("show", "any", "View", "View Managed Hosts, Remote Services, policies and status"),
    ("set", "any", "Change", "Create, add, change or enable configuration"),
    ("unset", "any", "Change", "Remove, delete, revoke, release or disable configuration"),
    ("test", "any", "Validate", "Validate configuration without changing product state"),
    ("system", "any", "System", "Updates, backup, restore, diagnostics and system operations"),
    ("menu", "any", "Session", "Open the guided menu"),
    ("help", "any", "Session", "Show help"),
    ("exit", "any", "Session", "Exit Data Relay Link"),
)

CATEGORY_ORDER = (
    "View",
    "Change",
    "Validate",
    "System",
    "Session",
)


# Surfaces intentionally absent from the public catalog (ARCH-AUDIT-001).
# Format: ("tool", "subcommand", "flag-or-*")
BACKEND_SURFACE_EXEMPT = frozenset(
    {
        # Compat / hidden create path; public create is always disabled.
        ("frp-egress", "create", "--enable"),
        ("frp-egress", "create", "--disabled"),
        # Short -o stays accepted by the backend; catalog advertises --output.
        ("frp-egress", "export", "-o"),
    }
)


def _normalize_flags(flags):
    """Accept ``_flag(...)`` dicts or legacy bare ``"--name"`` strings."""
    out = []
    for item in flags or ():
        if isinstance(item, dict):
            out.append(
                _flag(
                    item["name"],
                    arity=item.get("arity", 1),
                    choices=item.get("choices") or (),
                    hidden=item.get("hidden", False),
                    required=item.get("required", False),
                    description=item.get("description") or "",
                    metavar=item.get("metavar") or "",
                    examples=item.get("examples") or (),
                    effect=item.get("effect") or "",
                    risk=item.get("risk") or "",
                    type=item.get("type", ""),
                    unit=item.get("unit", ""),
                    default=item.get("default", ""),
                    maximum=item.get("maximum", ""),
                    platform=item.get("platform", ""),
                    role=item.get("role", ""),
                )
            )
            continue
        name = str(item)
        # Historical bare strings: treat known switches as arity-0.
        arity = 0 if name in _BOOLEAN_FLAG_NAMES else 1
        meta = _FLAG_DEFAULT_META.get(name, {})
        out.append(
            _flag(
                name,
                arity=arity,
                choices=meta.get("choices") or (),
                description=meta.get("description", ""),
                metavar=meta.get("metavar", ""),
                examples=meta.get("examples", ()),
                effect=meta.get("effect", ""),
                risk=meta.get("risk", ""),
                type=meta.get("type", ""),
                unit=meta.get("unit", ""),
                default=meta.get("default", ""),
                maximum=meta.get("maximum", ""),
                platform=meta.get("platform", ""),
                role=meta.get("role", ""),
            )
        )
    return tuple(out)


# Boolean switches historically listed as bare strings in flag tuples.
_BOOLEAN_FLAG_NAMES = frozenset(
    {
        "--one-line",
        "--ssh",
        "--rdp",
        "--yes",
        "--force",
        "--check",
        "--json",
        "--verbose",
        "--quiet",
        "--allow",
        "--deny",
        "--enable",
        "--disabled",
    }
)

# Shared help metadata applied when flags are listed as bare strings.
_FLAG_DEFAULT_META = {
    "--yes": {
        "description": "Confirm without an interactive prompt (automation)",
        "effect": "Skips y/N confirmation when the backend requires it",
        "risk": "security_widening",
    },
    "--force": {
        "description": "Override a safety gate (active publish or typed confirm)",
        "effect": "Bypasses an interactive or active-state guard",
        "risk": "irreversible",
    },
    "--ttl": {
        "description": "Temporary entry lifetime (access lists; max 3650d)",
        "metavar": "30m|1h|4h|1d",
        "examples": ("4h", "1d"),
        "effect": "Entry expires automatically after the TTL (maximum 3650d)",
        "risk": "metadata",
        "type": "duration",
        "unit": "s|m|h|d",
        "role": "access",
    },
    "--preset": {
        "description": "Service preset template (ssh, http, https, custom)",
        "metavar": "PRESET",
        "examples": ("ssh", "http", "https"),
        "effect": "Seeds target defaults from a preset",
        "risk": "metadata",
        "type": "enum",
        "choices": ("ssh", "http", "https", "custom"),
    },
    "--profile": {
        "description": "Service profile template name or id",
        "metavar": "PROFILE",
        "effect": "Copies template defaults into a pending service",
        "risk": "metadata",
        "type": "profile",
    },
    "--target-host": {
        "description": "Local target host or IP for the service",
        "metavar": "HOST",
        "type": "host",
        "risk": "metadata",
    },
    "--target-port": {
        "description": "Local target TCP port",
        "metavar": "PORT",
        "type": "integer",
        "unit": "port",
        "risk": "metadata",
    },
    "--health-timeout": {
        "description": "Health check timeout",
        "metavar": "SECONDS",
        "type": "integer",
        "unit": "seconds",
        "risk": "metadata",
    },
    "--health-interval": {
        "description": "Health check interval",
        "metavar": "SECONDS",
        "type": "integer",
        "unit": "seconds",
        "risk": "metadata",
    },
    "--older-than": {
        "description": "Purge enrollments older than this many days",
        "metavar": "DAYS",
        "type": "integer",
        "unit": "days",
        "default": 30,
        "effect": "Bulk purge terminal enrollment metadata",
        "risk": "irreversible",
    },
    "--name": {
        "description": "Human-readable name for the entry or object",
        "metavar": "NAME",
        "effect": "Sets display name only; selectors stay immutable IDs",
        "risk": "metadata",
    },
    "--output": {
        "description": "Write output to this path instead of stdout",
        "metavar": "PATH",
        "risk": "none",
    },
    "--description": {
        "description": "Free-form operator note",
        "metavar": "TEXT",
        "risk": "metadata",
    },
    "--source": {
        "description": "Source IP, CIDR, entry name, or entry id",
        "metavar": "IP|CIDR|NAME|ID",
        "risk": "metadata",
    },
    "--new-source": {
        "description": "Replacement source IP or CIDR",
        "metavar": "IP|CIDR",
        "risk": "metadata",
    },
    "--protocol": {
        "description": "Allowed application protocol",
        "metavar": "http|https|tcp",
        "choices": ("http", "https", "tcp"),
        "type": "enum",
        "risk": "metadata",
    },
}


def flag_names(flags, *, include_hidden=False):
    """Return advertised (or all) flag names from a command's flag metadata."""
    names = []
    for flag in _normalize_flags(flags):
        if flag["hidden"] and not include_hidden:
            continue
        names.append(flag["name"])
    return names


def _cmd(
    path,
    roles,
    category,
    summary,
    detail="",
    examples=(),
    args=(),
    flags=(),
    tail=None,
    internal=None,
    aliases=(),
    destructive=False,
    hidden=False,
    risk="none",
    confirmation="none",
    surface="",
    tail_fields=None,
):
    """Describe one canonical command.

    ``tail`` is ``None`` for a strict command (no tokens beyond ``args``),
    ``"flags"`` when trailing option flags are forwarded, and ``"any"`` when
    the remainder is an opaque passthrough.

    ``hidden=True`` keeps the command parseable (compat alias) but excludes it
    from Tab / help / menu / parity discovery surfaces.

    ``risk`` / ``confirmation`` are lightweight operator-facing metadata for
    help and tests (not an enforcement engine).

    ``surface`` may be ``""`` (public), ``legacy_only``, ``internal_only``, or
    ``hidden_compat`` for ARCH-AUDIT-001 reverse-parity annotations.
    """
    risk_text = str(risk or "none")
    confirm_text = str(confirmation or "none")
    surface_text = str(surface or "")
    if risk_text not in RISK_LEVELS:
        raise ValueError("unknown risk: %s" % risk_text)
    if confirm_text not in CONFIRMATION_MODES:
        raise ValueError("unknown confirmation: %s" % confirm_text)
    if surface_text and surface_text not in (
        "legacy_only",
        "internal_only",
        "hidden_compat",
    ):
        raise ValueError("unknown surface: %s" % surface_text)
    return {
        "path": tuple(path),
        "roles": roles,
        "category": category,
        "summary": summary,
        "detail": detail,
        "examples": tuple(examples),
        "args": tuple(args),
        "flags": _normalize_flags(flags),
        "tail": tail,
        "internal": internal,
        "aliases": tuple(tuple(a) for a in aliases),
        "destructive": bool(destructive),
        "hidden": bool(hidden),
        "risk": risk_text,
        "confirmation": confirm_text,
        "surface": surface_text,
        "tail_fields": tail_fields or {},
    }


# Historical inline command table removed. Current product surface is
# loaded from frp_cli_final_commands.json via _load_final_commands().
# Prior-release migration fixtures live under tests/fixtures only.
_MIGRATION_SOURCE_COMMANDS = ()



# --- FINAL PUBLIC COMMAND SSOT (v2.4.0) -----------------------------------
# Public grammar is the literal command tree in frp_cli_final_commands.json.
# Migration source above is retained only as a private reference for internals;
# it is NOT the public SSOT and is not flipped at runtime.

import json as _json
import os as _os

_FINAL_JSON = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "frp_cli_final_commands.json")


def _load_final_commands():
    with open(_FINAL_JSON, "r", encoding="utf-8") as fh:
        rows = _json.load(fh)
    out = []
    for row in rows:
        args = tuple(
            _arg(a["name"], a.get("complete"), required=a.get("required", True))
            for a in (row.get("args") or [])
        )
        raw_flags = row.get("flags") or []
        if raw_flags and isinstance(raw_flags[0] if raw_flags else None, str):
            raw_flags = [{"name": n, "hidden": True} for n in raw_flags]
        if not raw_flags and row.get("flag_names"):
            raw_flags = [{"name": n, "hidden": True} for n in row["flag_names"]]
        flags = []
        for f in raw_flags:
            if not isinstance(f, dict):
                f = {"name": str(f), "hidden": True}
            flags.append(
                _flag(
                    f["name"],
                    arity=f.get("arity", 1),
                    choices=tuple(f.get("choices") or ()),
                    hidden=bool(f.get("hidden", True)),
                    required=False,
                    description=f.get("description") or "",
                    metavar=f.get("metavar") or "",
                    examples=tuple(f.get("examples") or ()),
                    effect=f.get("effect") or "",
                    risk=f.get("risk") or "",
                    type=f.get("type", ""),
                    unit=f.get("unit", ""),
                    default=f.get("default", ""),
                    maximum=f.get("maximum", ""),
                    platform=f.get("platform", ""),
                    role=f.get("role", ""),
                )
            )
        flags = tuple(flags)
        out.append(
            _cmd(
                tuple(row["path"]),
                row["roles"],
                row["category"],
                row["summary"],
                detail=row.get("detail") or "",
                examples=tuple(row.get("examples") or ()),
                args=args,
                flags=flags,
                tail=row.get("tail"),
                tail_fields=row.get("tail_fields"),
                internal=tuple(row["internal"]) if row.get("internal") else None,
                aliases=tuple(tuple(a) for a in (row.get("aliases") or ())),
                destructive=bool(row.get("destructive")),
                hidden=bool(row.get("hidden")),
                risk=row.get("risk") or "none",
                confirmation=row.get("confirmation") or "none",
                # Hidden keeps parser compatibility without advertising nouns.
                # Do not auto-label as hidden_compat (forbidden on current gate).
                surface=str(row.get("surface") or ""),
            )
        )
    return tuple(out)


COMMANDS = _load_final_commands()
PUBLIC_COMMANDS = tuple(cmd for cmd in COMMANDS if not cmd.get("hidden"))
# Compatibility alias catalog must stay empty for current product surface.
# Historical aliases belong in migration fixtures / prior-release tests only.
# Public discovery must not advertise compatibility aliases.
HIDDEN_COMPAT_ALIASES = {}

# --- role helpers ---------------------------------------------------------
def role_parts(role):
    role = (role or "").strip().lower()
    return role in ("client", "partial_client"), role in ("server", "partial_server")


def role_allows(roles, role):
    client, server = role_parts(role)
    if roles == "any":
        # "any" means either installed product role, not an unrecognized or
        # combined role token. Keep the conflict token for the explicit
        # read-only diagnostics path; tools/frpctl rejects every other action
        # before dispatch when both role markers are present.
        return client or server or (role or "").strip().lower() == "conflict"
    if roles == "server":
        return server
    if roles == "client":
        return client
    return False


def roots_for_role(role):
    """Ordered canonical root actions visible for this host role."""
    out = []
    for name, roles, _category, _summary in ROOTS:
        if not role_allows(roles, role):
            continue
        if name in ("help", "menu", "exit"):
            out.append(name)
            continue
        if not _root_has_commands(name, role):
            continue
        out.append(name)
    return out

def root_rows(role):
    """(name, summary) rows for the canonical root actions."""
    rows = []
    allowed = set(roots_for_role(role))
    client, server = role_parts(role)
    for name, roles, _category, summary in ROOTS:
        if name not in allowed:
            continue
        if name == "show":
            if server and not client:
                summary = "View Managed Hosts, policies and status"
            elif client and not server:
                summary = "View Remote Services and status"
        elif name == "set":
            if client and not server:
                summary = "Create or change Remote Services on this Agent Host"
            elif server and not client:
                summary = "Create, add, change or enable Server configuration"
        elif name == "unset":
            if client and not server:
                summary = "Remove or disable Remote Services on this Agent Host"
            elif server and not client:
                summary = "Remove, delete, revoke, release or disable Server configuration"
        elif name == "test":
            if client and not server:
                summary = "Validate ConfigurationBundle without mutation"
            elif server and not client:
                summary = "Check policy decisions and ConfigurationBundle without changing configuration"
            else:
                summary = "Validate configuration without changing product state"
        elif name == "system":
            if client and not server:
                summary = "Updates, diagnostics and Agent system operations"
            elif server and not client:
                summary = "Updates, backup, restore, diagnostics and system operations"
        rows.append((name, summary))
    return rows

def _root_has_commands(root, role):
    for cmd in COMMANDS:
        if cmd["path"][0] == root and role_allows(cmd["roles"], role):
            return True
    return False


def commands_for_role(role):
    return [cmd for cmd in COMMANDS if role_allows(cmd["roles"], role)]


def subcommands(root, role):
    """Ordered (action, summary) pairs under one root resource."""
    rows = []
    seen = set()
    for cmd in COMMANDS:
        path = cmd["path"]
        if len(path) < 2 or path[0] != root:
            continue
        if cmd.get("hidden"):
            continue
        if not role_allows(cmd["roles"], role):
            continue
        if path[1] in seen:
            continue
        seen.add(path[1])
        rows.append((path[1], cmd["summary"]))
    return rows


AI_IDENTITY_ACTIONS = {
    "rotate": (True, "security_change", (), "Rotate invalidates the previous active credential and issues a replacement secret once."),
    "revoke": (True, "outage", (), "Revoke removes active credential material and interrupts clients using it."),
    "authentication": (True, "security_change", (_arg("<static-bearer|oauth>", ("static-bearer", "oauth")),), "Configure the authentication method."),
    "oauth-redirect": (True, "security_change", (_arg("<URI>"),), "Register an OAuth redirect URI."),
    "approve": (False, "security_widening", (_arg("<PENDING-ID>"),), "Approve one pending OAuth request for this Identity. Browser continuation delivers the code once."),
    "deny": (False, "security_change", (_arg("<PENDING-ID>"),), "Deny one pending OAuth request for this Identity."),
}


def ai_identity_action_error(tokens):
    if list(tokens[:2]) != ["set", "ai-identity"] or len(tokens) < 4:
        return None
    action = tokens[3]
    if action not in AI_IDENTITY_ACTIONS:
        return "Unknown AI Identity operation: %s" % action
    operands = AI_IDENTITY_ACTIONS[action][2]
    expected = 4 + len(operands)
    if len(tokens) > expected:
        return "unexpected argument: %s" % tokens[expected]
    if len(tokens) < expected:
        return "Missing argument: %s" % operands[len(tokens) - 4]["name"]
    for arg, value in zip(operands, tokens[4:]):
        choices = arg["complete"]
        if isinstance(choices, (list, tuple)) and value not in choices:
            return "invalid value: expected %s" % "|".join(choices)
    return None


def find(tokens, role=None, include_aliases=False):
    """Longest canonical command whose path is a prefix of ``tokens``.

    The historical ``include_aliases`` argument is inert: there are no aliases.
    """
    best = None
    best_len = -1
    for cmd in COMMANDS:
        candidates = [cmd["path"]]
        for path in candidates:
            path = tuple(path)
            if len(tokens) < len(path):
                continue
            if tuple(tokens[: len(path)]) != path:
                continue
            if role is not None and not role_allows(cmd["roles"], role):
                continue
            if len(path) > best_len:
                best = cmd
                best_len = len(path)
    if best is not None and best["path"] in (("set", "managed-host"), ("unset", "managed-host")) \
            and len(tokens) >= 4 and tokens[3] == "remote-service":
        setting = best["path"][0] == "set"
        args = (_arg("HOST", C_CLIENT), _arg("remote-service", ["remote-service"]),
                _arg("<NAME>", C_CLIENT_SERVICE))
        best = dict(best, args=args, tail="any" if setting else None,
                    tail_fields={"destination": None, "service": None, "hostname": None,
                                 "publication": ["fqdn","port"], "application": ["http","https"],
                                 "public-scheme": ["http","https"], "tls": ["server","passthrough"],
                                 "origin-host":None,"origin-tls-name":None,"origin-trust":None,
                                 "move":["start","finish","cancel"],"hostname":["auto"],
                                 "enabled": False, "disabled": False}
                    if setting else {}, destructive=True, risk="outage" if setting else "irreversible",
                    confirmation="y_n",
                    summary=("Create or edit" if setting else "Delete") + " an owned Remote Service from the Server",
                    detail="Port requests are applied by the authenticated owning Agent. "
                           "A service published by hostname takes effect on the Server at once. "
                           "New services default to this-host; existing edits preserve destination. "
                           "Remote Access policy is unchanged.",
                    examples=(("set managed-host ubuntu-prod remote-service https",
                               "set managed-host ubuntu-prod remote-service portal service https publication fqdn enabled")
                              if setting else ("unset managed-host ubuntu-prod remote-service https",)))
    if best is not None and best["path"] == ("set", "ai-identity") and len(tokens) >= 4 and tokens[3] in ("rotate", "revoke"):
        best = dict(best, destructive=True, risk="outage", confirmation="y_n")
    if best is not None and best["path"] == ("set", "managed-host") and len(tokens) >= 4 and tokens[3] == "group":
        # Asks only when AI Access Rules use the group: they cover the host afterwards.
        best = dict(best, confirmation="y_n")
    if best is not None and best["path"] == ("unset", "managed-host") \
            and len(tokens) >= 4 and tokens[3] == "group":
        # This positional leaf removes inventory membership, not the Host.
        # Return a copy so retirement metadata stays unchanged in the catalog.
        best = dict(best, destructive=False, risk="none", confirmation="none")
        best["summary"] = "Remove a Managed Host Group membership"
        best["detail"] = (
            "Remove only this Managed Host Group membership. Identity, Remote "
            "Services and public ports are unchanged. The explicit command "
            "is sufficient approval; no additional confirmation is required."
        )
        # The shared row advertises group|remote-service; this leaf is the group form only.
        group_args = list(best["args"])
        group_args[1] = dict(group_args[1], name="group", complete=["group"])
        group_args[2] = dict(group_args[2], name="<GROUP>")
        best["args"] = tuple(group_args)
        best["help_args"] = tuple(dict(arg, required=True) for arg in best["args"])
        best["examples"] = ("unset managed-host ubuntu-prod group edge",)
    if best is not None and best["path"] == ("set", "ai-identity") and len(tokens) >= 4:
        action = tokens[3]
        if action in AI_IDENTITY_ACTIONS:
            destructive, risk, operands, detail = AI_IDENTITY_ACTIONS[action]
            args = (_arg("<IDENTITY>", "ai-principals"), _arg(action), *operands)
            best = dict(best, destructive=destructive, risk=risk, confirmation="none",
                        summary="Manage AI Identity: %s" % action, args=args, tail=None,
                        detail=detail + " The explicit command is the operator decision.",
                        examples=("set ai-identity example-ai " + action + "".join(" " + a["name"] for a in operands),))
    return best


def resolve_tokens(tokens, role=None):
    """Return canonical input unchanged; the v2.4 public catalog has no aliases."""
    return list(tokens)



def usage_line(cmd):
    parts = list(cmd["path"])
    for arg in cmd.get("help_args", cmd["args"]):
        name = arg["name"]
        parts.append(name if arg["required"] else "[%s]" % name)
    # Public UX is positional / guided — never advertise [options].
    if cmd["tail"] == "any":
        parts.append("...")
    return " ".join(parts)


# --- alias expansion ------------------------------------------------------






# --- canonical -> internal verb-first rewrite -----------------------------
























# v2.4 is an unreleased greenfield public CLI. Resource-first and flat
# compatibility spellings are intentionally not rewritten into canonical
# action-first commands.
REWRITES = {}
AMBIGUOUS_ROOTS = ()


def canonical_actions(root):
    return tuple(
        cmd["path"][1] for cmd in COMMANDS if len(cmd["path"]) > 1 and cmd["path"][0] == root
    )


def to_internal(tokens):
    """Rewrite a final public token list into dispatcher tokens.

    Returns ``None`` when ``tokens`` is not a known command (public or alias).
    """
    if not tokens:
        return None
    original = [str(t) for t in tokens]
    # Dispatcher receives only canonical commands from the public grammar.
    cmd = find(original)
    if cmd is None:
        return None
    path = cmd["path"]
    work = list(original)
    rest = list(work[len(path):])

    CONTROL_PLANE_RES = {
        "objects",
        "object",
        "object-groups",
        "object-group",
        "managed-endpoints",
        "managed-endpoint",
        "published-services",
        "published-service",
        "service-presets",
        "service-preset",
        "remote-access",
        "internet-access",
        "client-groups",
        "client-group",
        "ai-principals",
        "ai-principal",
        "ai-access",
        "ai-activity",
        "fixed-tcp",
        "configuration",
    }
    if len(path) >= 2 and path[0] in ("show", "set", "unset", "test") and path[1] in CONTROL_PLANE_RES:
        return list(work)
    if path[:3] in (
        ("system", "export", "configuration"),
        ("system", "apply", "configuration"),
        ("system", "diff", "configuration"),
    ):
        return list(work)
    if path[:2] in (
        ("system", "revisions"),
        ("system", "revision"),
        ("system", "diff"),
        ("system", "rollback"),
    ):
        return list(work)

    # --- Merged final-grammar specials (preserve distinct safety semantics) ---
    if path == ("set", "managed-host"):
        if len(rest) >= 3 and rest[1] == "group":
            return ["add", "client", rest[0], "group", rest[2]] + rest[3:]
        return list(work)

    if path == ("unset", "managed-host"):
        if len(rest) >= 3 and rest[1] == "group":
            return ["remove", "client", rest[0], "group", rest[2]] + rest[3:]
        return list(work)

    if path == ("set", "client"):
        if not rest:
            return ["create", "zero-touch"]
        # set client <CLIENT> group <GROUP>
        if len(rest) >= 3 and rest[1] == "group":
            return ["add", "client", rest[0], "group", rest[2]] + rest[3:]
        # metadata
        return ["set", "client"] + rest

    if path == ("unset", "client"):
        if not rest:
            return ["unset", "client"]
        client = rest[0]
        if len(rest) == 1:
            return ["release", "client", client]
        if rest[1] == "trust":
            return ["revoke", "client", client] + rest[2:]
        if rest[1] == "service" and len(rest) >= 3:
            return ["release", "service", client, rest[2]] + rest[3:]
        if rest[1] == "group" and len(rest) >= 3:
            return ["remove", "client", client, "group", rest[2]] + rest[3:]
        # metadata label/note/tag
        return ["unset", "client"] + rest

    if path == ("set", "managed-host-group"):
        if not rest:
            return ["set", "group"]
        if len(rest) == 1:
            return ["create", "group", rest[0]]
        if len(rest) >= 3 and rest[1] in ("name", "description"):
            return ["set", "group"] + rest
        return ["create", "group"] + rest

    if path == ("set", "enrollment"):
        if rest[:1] == ["zero-touch"]:
            return ["create", "zero-touch"] + rest[1:]
        if rest[:1] == ["manual"]:
            return ["create", "enrollment"] + rest[1:]
        return ["create", "enrollment"] + rest

    if path == ("set", "enrollment", "bulk"):
        return ["create", "enrollments"] + rest

    if path == ("set", "service-profile"):
        if not rest:
            return ["set", "service-profile"]
        if len(rest) == 1:
            return ["create", "service-profile", rest[0]]
        # Positional property edit: set service-profile <P> name|preset|… <value>
        props = (
            "name", "description", "preset", "target-host", "target-port",
            "health-type", "health-timeout", "health-interval", "health-max-failed", "health-path",
        )
        if len(rest) >= 3 and rest[1] in props:
            return ["set", "service-profile"] + rest
        # Create-time machine flags (--preset, --target-host, …).
        return ["create", "service-profile"] + rest

    if path == ("set", "acl"):
        if not rest:
            return ["set", "acl"]
        if len(rest) == 1:
            return ["create", "access-list", rest[0]]
        if len(rest) >= 3 and rest[1] == "source":
            return ["add", "access-source", rest[0], rest[2]] + rest[3:]
        if len(rest) >= 4 and rest[1] == "service":
            # set acl <ACL> service <CLIENT> <SERVICE> → assign list to service
            return ["set", "access-assign", rest[2], rest[3], rest[0]] + rest[4:]
        if len(rest) >= 3 and rest[1] in ("name", "description"):
            return ["set", "access-list", rest[0], rest[1], rest[2]] + rest[3:]
        # Create-time machine flags (--description / --name). Positional
        # name|description is metadata edit; --yes marks confirmed edit-info.
        if any(str(t).startswith("-") for t in rest[1:]):
            if "--yes" in rest:
                return ["set", "access-list"] + rest
            return ["create", "access-list"] + rest
        return ["set", "access-list"] + rest

    if path == ("set", "access-rule"):
        if not rest:
            return ["set", "access-rule"]
        if len(rest) == 1:
            return ["create", "access-list", rest[0]]
        if any(str(t).startswith("-") for t in rest[1:]):
            if "--yes" in rest:
                return ["set", "access-list"] + rest
            return ["create", "access-list"] + rest
        return ["set", "access-list"] + rest

    if path == ("set", "access-source"):
        if not rest:
            return ["set", "access-source"]
        # --new-source marks atomic replace; otherwise add.
        if "--new-source" in rest:
            return ["set", "access-source"] + rest
        return ["add", "access-source"] + rest

    if path == ("set", "service-access"):
        return ["set", "access-assign"] + rest

    if path == ("unset", "service-access"):
        return ["set", "access-public"] + rest

    if path == ("set", "internet-profile"):
        if not rest:
            return ["set", "internet-profile"]
        if len(rest) == 1:
            return ["create", "egress-profile", rest[0]]
        if len(rest) >= 2 and rest[1] == "enabled":
            return ["enable", "egress-profile", rest[0]] + rest[2:]
        if len(rest) >= 3 and rest[1] == "template":
            # egress recipe apply <TEMPLATE> --name <NEW_PROFILE>
            return ["egress", "recipe", "apply", rest[2], "--name", rest[0]] + rest[3:]
        if len(rest) >= 3 and rest[1] == "source":
            return ["add", "egress-source", rest[0], rest[2]] + rest[3:]
        if len(rest) >= 5 and rest[1] == "destination":
            # Keep positional PROTOCOL for match → backend --protocol mapping.
            return [
                "add",
                "egress-destination",
                rest[0],
                rest[2],
                rest[3],
                rest[4],
            ] + rest[5:]
        if len(rest) >= 3 and rest[1] in ("name", "description"):
            return ["set", "egress-profile"] + rest
        return ["set", "egress-profile"] + rest

    if path == ("set", "internet-source"):
        if len(rest) >= 2:
            return ["add", "egress-source", rest[0], rest[1]] + rest[2:]
        return ["add", "egress-source"] + rest

    if path == ("set", "internet-destination"):
        if len(rest) >= 4:
            # Keep positional PROTOCOL for match → backend --protocol mapping.
            return ["add", "egress-destination", rest[0], rest[1], rest[2], rest[3]] + rest[4:]
        return ["add", "egress-destination"] + rest

    if path == ("set", "server"):
        return ["set", "server"] + rest

    if path == ("set", "service"):
        if not rest:
            return ["add", "service"]
        if len(rest) >= 2 and rest[1] == "enabled":
            return ["enable", "service", rest[0]] + rest[2:]
        # Create/add with machine flags only: set service --profile …
        if str(rest[0]).startswith("-"):
            return ["add", "service"] + rest
        return ["set", "service"] + rest

    if path == ("unset", "service"):
        # Only enabled is supported publicly
        if len(rest) >= 2 and rest[1] == "enabled":
            return ["disable", "service", rest[0]] + rest[2:]
        return ["disable", "service"] + rest

    if path == ("unset", "managed-host-group"):
        return ["delete", "group"] + rest

    if path == ("unset", "enrollment"):
        # State-aware handling is done in the match/dispatch layer.
        return ["unset", "enrollment"] + rest

    if path == ("unset", "service-profile"):
        return ["delete", "service-profile"] + rest

    if path == ("unset", "acl"):
        if not rest:
            return ["unset", "acl"]
        if len(rest) >= 3 and rest[1] == "source":
            return ["remove", "access-source", rest[0], rest[2]] + rest[3:]
        if len(rest) >= 4 and rest[1] == "service":
            # Preserve the ACL selector so the backend can fail closed when the
            # service is not actually assigned to that ACL (never silently
            # broaden via a typo'd selector).
            return ["access", "unassign", rest[0], rest[2], rest[3]] + rest[4:]
        return ["delete", "access-list", rest[0]] + rest[1:]

    if path == ("unset", "access-rule"):
        return ["delete", "access-list"] + rest

    if path == ("unset", "access-source"):
        return ["remove", "access-source"] + rest

    if path == ("unset", "internet-profile"):
        if not rest:
            return ["unset", "internet-profile"]
        if len(rest) >= 2 and rest[1] == "enabled":
            return ["disable", "egress-profile", rest[0]] + rest[2:]
        if len(rest) >= 3 and rest[1] == "source":
            return ["remove", "egress-source", rest[0], rest[2]] + rest[3:]
        if len(rest) >= 4 and rest[1] == "destination":
            return [
                "remove",
                "egress-destination",
                rest[0],
                rest[2],
                rest[3],
            ] + rest[4:]
        return ["delete", "egress-profile"] + rest

    if path == ("unset", "internet-source"):
        return ["remove", "egress-source"] + rest

    if path == ("unset", "internet-destination"):
        return ["remove", "egress-destination"] + rest

    if path == ("unset", "server"):
        return ["unset", "server"] + rest

    if path == ("show", "acls"):
        return ["show", "access-lists"] + rest
    if path == ("show", "acl"):
        return ["show", "access-list"] + rest
    if path == ("show", "access-rules"):
        return ["show", "access-lists"] + rest
    if path == ("show", "access-rule"):
        return ["show", "access-list"] + rest
    if path == ("show", "internet"):
        # Product status lives in the control plane. The legacy frp-egress
        # management command is not installed.
        return ["show", "internet"] + rest
    if path == ("show", "internet-profiles"):
        return ["show", "egress-profiles"] + rest
    if path == ("show", "internet-profile"):
        return ["show", "egress-profile"] + rest
    if path == ("show", "internet-templates"):
        return ["egress", "recipe", "list"] + rest
    if path == ("show", "internet-template"):
        return ["egress", "recipe", "show"] + rest

    if path == ("test", "internet"):
        # Policy + DNS evaluation is a control-plane command. Optional
        # PROTOCOL is interpreted there, not by the removed frp-egress tool.
        return ["test", "internet"] + rest
    if path == ("test", "fixed-tcp"):
        return ["egress", "tcp", "explain"] + rest
    if path == ("test", "acl"):
        return ["test", "access"] + rest
    if path == ("test", "access"):
        return ["test", "access"] + rest

    if path == ("system", "version"):
        return ["show", "version"] + rest
    if path == ("system", "status"):
        # Detailed server host view. system server-status remains a compatibility alias.
        return ["server-status"] + rest
    if path == ("system", "info"):
        return ["show", "info"] + rest
    if path == ("system", "backup"):
        return ["create", "backup"] + rest
    if path == ("system", "restore"):
        return ["restore", "backup"] + rest
    if path == ("system", "update", "product"):
        return ["update", "product"] + rest
    if path == ("system", "update", "engine"):
        return ["update", "engine"] + rest
    if path == ("system", "update", "check-engine"):
        return ["show", "upstream"] + rest
    if path == ("system", "diagnostics"):
        if rest and rest[0] in ("control-plane", "runtime", "mcp"):
            return ["system", "diagnostics"] + rest
        return ["doctor"] + rest
    if path == ("system", "support-bundle"):
        # Direct dispatcher action (not create support-bundle).
        if rest and rest[0] in ("help", "-h", "--help"):
            # Never write a (diagnostic) bundle named after the help token.
            return ["support-bundle", "--help"]
        if rest:
            return ["support-bundle", "--output"] + list(rest[1:] if rest[0] == "--output" else rest)
        return ["support-bundle"]
    if path == ("system", "audit"):
        return ["show", "audit"] + rest
    if path == ("system", "export", "internet-profile"):
        if len(rest) >= 2:
            return ["export", "egress", rest[0], "--output", rest[1]] + list(rest[2:])
        return ["export", "egress"] + rest
    if path == ("system", "import", "internet-profile"):
        return ["import", "egress"] + rest
    if path == ("system", "diff", "internet-profile"):
        return ["diff", "egress"] + rest
    if path == ("system", "cleanup", "access-rule"):
        # system cleanup access-rule <RULE> expired → frp-access remove-expired
        rule_tokens = [t for t in rest if t != "expired"]
        return ["access", "remove-expired"] + rule_tokens
    if path == ("system", "services", "apply"):
        return ["apply"] + rest
    if path == ("system", "services", "discard"):
        return ["discard"] + rest
    if path == ("system", "services", "sync"):
        return ["sync"] + rest
    if path == ("system", "pause"):
        return ["pause"] + rest
    if path == ("system", "resume"):
        return ["resume"] + rest
    if path == ("system", "restart"):
        return ["restart"] + rest
    if path == ("set", "proxy"):
        return ["proxy", "set"] + rest
    if path == ("show", "proxy"):
        return ["proxy", "show"] + rest
    if path == ("unset", "proxy"):
        return ["proxy", "unset"] + rest
    if path == ("system", "autostart"):
        return ["autostart"] + rest
    if path == ("system", "autostart", "enable"):
        return ["autostart", "enable"] + rest
    if path == ("system", "autostart", "disable"):
        return ["autostart", "disable"] + rest
    if path == ("system", "uninstall"):
        return ["uninstall"] + rest
    if path == ("system", "history"):
        return ["history"] + rest
    if path == ("system", "clear"):
        return ["clear"] + rest

    internal = cmd["internal"]
    if internal is None:
        return list(path) + rest
    return list(internal) + rest





def strict_error(tokens):
    """Reject unexpected trailing arguments and flag arity mistakes (CLI-016 / AUDIT-014).

    Returns an error message, or ``None`` when the token list is acceptable.
    """
    error = ai_identity_action_error(tokens)
    if error:
        return error
    cmd = find(tokens, include_aliases=True)
    if cmd is None:
        return None
    # Normalize to canonical path length when tokens used a hidden alias.
    resolved = resolve_tokens(tokens)
    rest = list(resolved[len(cmd["path"]) :])
    idx = 0
    used = 0
    slots = len(cmd["args"])
    if cmd["tail"] == "any":
        # Arbitrary positionals allowed — advance to the first flag (if any).
        while idx < len(rest) and not str(rest[idx]).startswith("-"):
            idx += 1
    else:
        while idx < len(rest) and used < slots and not rest[idx].startswith("-"):
            idx += 1
            used += 1
        if cmd["tail"] is None:
            # Required positionals only — but still allow declared trailing flags
            # (e.g. system cleanup access-rule <RULE> expired --yes).
            if idx < len(rest) and not str(rest[idx]).startswith("-"):
                return "unexpected argument: %s" % rest[idx]
    # Trailing option flags: enforce arity for catalog-known flags; reject
    # stray positionals. Unknown flags stay forwarded to the backend tool.
    known = {flag["name"]: flag for flag in cmd["flags"]}
    seen_flags = set()
    while idx < len(rest):
        tok = rest[idx]
        if not tok.startswith("-"):
            if cmd["tail"] == "any":
                # Positionals may interleave after flags for free-form tails;
                # skip them without treating as errors.
                idx += 1
                continue
            return "unexpected argument: %s" % tok
        flag = known.get(tok)
        if flag is None:
            idx += 1
            if idx < len(rest) and not rest[idx].startswith("-"):
                idx += 1
            continue
        if flag["arity"] == 0:
            if idx + 1 < len(rest) and not rest[idx + 1].startswith("-"):
                return "flag %s does not take a value" % tok
            seen_flags.add(tok)
            idx += 1
            continue
        if idx + 1 >= len(rest) or rest[idx + 1].startswith("-"):
            return "missing value for %s" % tok
        value = rest[idx + 1]
        if flag["choices"] and value not in flag["choices"]:
            return "invalid value for %s: expected %s" % (
                tok,
                "|".join(flag["choices"]),
            )
        seen_flags.add(tok)
        idx += 2
    for flag in cmd["flags"]:
        # Hidden flags are never required on the public grammar.
        if flag.get("required") and not flag.get("hidden") and flag["name"] not in seen_flags:
            return "missing required flag: %s" % flag["name"]
    return None


# --- help rendering -------------------------------------------------------
def _fmt_rows(rows, indent="  "):
    rows = [(name, desc) for name, desc in rows]
    if not rows:
        return []
    width = max(len(name) for name, _desc in rows)
    out = []
    for name, desc in rows:
        if desc:
            out.append("%s%s  %s" % (indent, name.ljust(width), desc))
        else:
            out.append("%s%s" % (indent, name))
    return out


def root_help(role):
    """Root help — same mental model as bare '?'."""
    return root_command_overview(role, detailed=True)


def concise_root(role):
    """Short root listing used by bare '?'."""
    return root_command_overview(role, detailed=False)


def domain_overview(role, detailed=False):
    """Compatibility alias for root_command_overview."""
    return root_command_overview(role, detailed=detailed)


def root_command_overview(role, detailed=False):
    """Final public root command overview for help / '?'."""
    client, server = role_parts(role)
    lines = [
        "Data Relay Link",
        "===============",
        "",
    ]
    rows = []
    for name, summary in root_rows(role):
        rows.append((name, summary))
    # Render each root with its summary and discovery tip for primary verbs.
    tip_roots = {"show", "set", "unset", "test", "system"}
    for name, summary in rows:
        lines.append(name)
        if summary:
            lines.append("  %s" % summary)
        if name in tip_roots:
            lines.append("  Type: %s ?" % name)
        lines.append("")
    lines.extend(
        [
            "Tip:",
            '  Type "<command> ?" or press Tab to see valid next choices.',
            "",
        ]
    )
    if detailed:
        lines.extend(["Help topics:"])
        client, server = role_parts(role)
        if server or not client:
            lines.extend(
                [
                    "  help managed-hosts",
                    "  help network-objects",
                    "  help service-objects",
                    "  help remote-access",
                    "  help internet-access",
                    "  help ai-access",
                ]
            )
        # Server operators also need the Agent ownership/inspection guidance.
        lines.append("  help remote-services")
        lines.extend(
            [
                "  help system",
                "  help configuration",
                "  help workflows",
                "  help commands",
                "",
                "Relay Engine (FRP) is the upstream tunnel engine.",
                "This project does not fork FRP.",
                "",
            ]
        )
    return "\n".join(lines)


def domain_help(topic, role):
    """Conceptual help for product domains (v2.4 public nouns)."""
    topic = str(topic or "").strip().lower()
    client, server = role_parts(role)
    if topic == "configuration":
        context = "server" if server else "agent"
        sections = ("networkObjects, networkGroups, serviceObjects, serviceGroups, permissionObjects, "
                    "permissionGroups, remoteAccess, internetAccess, aiAccess" if server else "remoteServices")
        return (
            "ConfigurationBundle\n===================\n\n"
            "Start with system export configuration <FILE> for this host's redacted format.\n"
            "Minimal no-change YAML (no apiVersion or kind fields):\n"
            "configurationBundle:\n  context: " + context + "\n\n"
            "Allowed sections: " + sections + ". Unsupported or wrong-role sections are rejected.\n"
            "Sections and objects omitted from a bundle remain unchanged; state: absent explicitly deletes an object.\n"
            "An identical bundle produces NO CHANGE. Dependencies are validated before atomic apply on this host.\n"
            + ("Optional sourceRevision is the Server base revision; a stale value rejects apply without changes.\n" if server else "")
            + "Validate with test configuration <FILE>, inspect system diff configuration <FILE>, then review system apply configuration <FILE>.\n"
            "Use '-' for stdin; in the interactive CLI finish the YAML with a line containing :end.\n"
        )
    if topic in ("managed-host", "managed-hosts"):
        if not server:
            return "Managed Hosts help is available on a Data Relay Link server.\n"
        return (
            "Managed Hosts\n"
            "=============\n\n"
            "Managed Hosts are enrolled machines managed by this server.\n"
            "A Managed Host may also be selected as a Network Object where valid.\n\n"
            "Guided path:\n"
            "  menu → Managed Hosts\n\n"
            "Everyday commands:\n"
            "  show managed-hosts\n"
            "  show managed-services\n"
            "  show managed-host <HOST>\n"
            "  show managed-host <HOST> remote-services\n"
                "  show managed-host <HOST> remote-services moves\n"
            "  set managed-host <HOST> remote-service <NAME>\n"
            "  unset managed-host <HOST> remote-service <NAME>\n"
            "  show managed-host <HOST> agent\n"
            "  show managed-host <HOST> addresses\n"
            "  set enrollment\n"
            "  set enrollment zero-touch\n"
            "  unset managed-host <HOST>\n\n"
            "Before retirement, inspect dependencies on the Server:\n"
            "  show network-object <NAME> references\n"
            "Use the Managed Host's Network Object name.\n"
        )
    if topic in ("network-object", "network-objects"):
        if not server:
            return "Network Objects help is available on a Data Relay Link server.\n"
        return (
            "Network Objects\n"
            "===============\n\n"
            "Reusable IP, CIDR, FQDN and Managed Host selectors.\n"
            "Network Groups are flat collections of Network Objects.\n\n"
            "Guided path:\n"
            "  menu → Network Objects\n\n"
            "Everyday commands:\n"
            "  show network-objects\n"
            "  show network-object <NAME>\n"
            "  show network-object <NAME> references\n"
            "  set network-object <NAME> type <ip|cidr|fqdn> value <VALUE>\n"
            "  set network-object <NAME> value <VALUE>\n"
            "  set network-group <NAME> members a,b,c\n"
            "  show network-group <NAME> references\n"
            "  unset network-object <NAME>\n"
            "\nConcurrent administrator edits:\n"
            "  Read configuration revision from show network-object <NAME>.\n"
            "  To reject a stale update from a shell, use:\n"
            "  sudo env DRLINK_EXPECTED_REVISION=<REV> drlink set network-object <NAME> value <VALUE>\n"
            "  A revision mismatch reports REVISION_CONFLICT; no change is made.\n"
        )
    if topic in ("service-object", "service-objects"):
        if not server:
            return "Service Objects help is available on a Data Relay Link server.\n"
        return (
            "Service Objects\n"
            "===============\n\n"
            "TCP, UDP and Fixed TCP service definitions.\n"
            "Fixed TCP is a Service Object subtype with a separate endpoint pool.\n"
            "The default Fixed TCP endpoint pool is 6200-6299 (100 endpoints); server configuration may override this range.\n\n"
            "Guided path:\n"
            "  menu → Service Objects\n\n"
            "Everyday commands:\n"
            "  show service-objects\n"
            "  show service-object <NAME>\n"
            "  show service-object <NAME> references\n"
            "  set service-object <NAME> type <tcp|udp|fixed-tcp> port <PORT>\n"
            "  set service-object <NAME> port <PORT>\n"
            "  set service-object <NAME> application <tcp|http|https>\n"
            "  Application describes ordinary TCP intent; it does not enable shared ingress.\n"
            "  set service-group <NAME> members a,b\n"
            "  show service-group <NAME> references\n"
        )
    if topic == "remote-access":
        if not server:
            return "Remote Access help is available on a Data Relay Link server.\n"
        return (
            "Remote Access\n"
            "=============\n\n"
            "BLACKLIST / WHITELIST authorization for Remote Services.\n"
            "No ordering model. Rules authorize; they do not create connectivity.\n\n"
            "Guided path:\n"
            "  menu → Remote Access\n\n"
            "Everyday commands:\n"
            "  show remote-access\n"
            "  set remote-access <RULE>\n"
            "  set remote-access enabled|disabled\n"
            "A Rule name creates/edits one Rule; Rule-local enabled|disabled changes only that Rule.\n"
            "The root enabled|disabled form controls global enforcement; disabled means ALLOW ALL.\n"
            "The reserved global tokens enabled and disabled cannot be Rule names.\n"
            "  test remote-access source <SRC> destination <DST> service <SVC>\n"
        )
    if topic == "managed-services":
        if not server:
            return "Managed Services inventory is available on a Data Relay Link server.\n"
        return ("Managed Services\n================\n\n"
                "  show managed-services\n\n"
                "List Port and hostname publications with host, service, target and status.\n"
                "Public connection: SSH command, HTTP/HTTPS URL, RDP command or host:port. Replace <username> before SSH.\n"
                "INGRESS_READY: visitors reach the hostname. UNVERIFIED: the Server serves it, not confirmed from outside. PENDING_INGRESS: not served yet.\n"
                "Disabled and pending mappings are included; released mappings are excluded.\n")
    if topic in ("remote-service", "remote-services"):
        if server:
            return (
                "Remote Services are owned by Agent Hosts.\n\n"
                "On the Server:\n"
                "  show managed-services\n"
                "  show managed-host <HOST> remote-services\n"
                "  show managed-host <HOST> remote-services moves\n"
                "  set managed-host <HOST> remote-service <NAME>\n"
                "  unset managed-host <HOST> remote-service <NAME>\n"
                "  set managed-host <HOST> remote-service <NAME> service <SERVICE> enabled|disabled\n"
                "  set managed-host <HOST> remote-service <NAME> service https publication fqdn enabled\n"
                "Port requests are applied by the owning Agent; PENDING is not active yet.\n"
                "With publication fqdn the Server serves the hostname at once when web publishing is enabled.\n"
                "New services default to this-host.\n\n"
                "On an Agent Host:\n"
                "  show remote-services\n"
                "  set remote-service <NAME>\n"
            )
        return (
            "Remote Services\n"
            "===============\n\n"
            "Agent-local connectivity objects with DRLink endpoints.\n"
            "UDP Remote Service is not supported.\n"
            "SERVICE selects a Server-defined TCP or Fixed TCP Service Object.\n"
            "The Server allocates/reserves the public endpoint; do not choose a public port on the Agent.\n"
            "Use this-host or a registered Network Object / Managed Host name as the destination.\n"
            "Literal IP/FQDN values must first be registered as a Network Object on the Server.\n"
            "A new Remote Service name creates one; an existing name opens its edit Wizard.\n\n"
            "Everyday commands:\n"
            "  show remote-services\n"
            "  show remote-service <NAME>\n"
            "  set remote-service <NAME>   (reviewed create/edit wizard)\n"
            "  set remote-service <NAME> service <SERVICE> enabled|disabled\n"
            "  set remote-service <NAME> service https publication fqdn enabled\n"
            "  New services default to this-host. Optional destination <DEST>, hostname <FQDN|none> (port) or <auto|FQDN> (FQDN).\n"
            "  Existing edits preserve omitted fields.\n"
            "  With publication fqdn the Server serves the hostname at once when web publishing is enabled there.\n"
            "  unset remote-service <NAME>   (interactive y/N confirmation required)\n"
        )
    if topic == "internet-access":
        if not server:
            return "Internet Access help is available on a Data Relay Link server.\n"
        return (
            "Internet Access\n"
            "===============\n\n"
            "WHITELIST-only, deny-by-default authorization for outbound access.\n"
            "Supports TCP, HTTP and HTTPS CONNECT; UDP Service Objects and Service Groups containing UDP are rejected.\n"
            "Managed Host may be used as a source; Managed Host destination is rejected.\n\n"
            "Guided path:\n"
            "  menu → Internet Access\n\n"
            "Everyday commands:\n"
            "  show internet-access\n"
            "  set internet-access <RULE>\n"
            "  set internet-access enabled|disabled\n"
            "A Rule name creates/edits one Rule; Rule-local enabled|disabled changes only that Rule.\n"
            "The root enabled|disabled form controls global enforcement; disabled means DENY ALL.\n"
            "The reserved global tokens enabled and disabled cannot be Rule names.\n"
            "  test internet-access source <SRC> destination <DST> service <SVC>\n"
        )
    if topic == "mcp-server":
        if not server:
            return "MCP Server Settings are available on a Data Relay Link server.\n"
        return ("MCP Server Settings\n===================\n\n"
                "set mcp-server guides endpoint/TLS configuration and then reviews Server execution; diagnostics is separate.\n"
                "Use set ai-identity to connect and authenticate an AI client; set ai-access to grant access.\n"
                "Server execution requires explicit local administrator approval. It never creates an AI Access Rule.\n"
                "menu → AI Access → MCP Server Settings\n")
    if topic in ("ai-access", "mcp", "ai-identity", "ai-identities"):
        if not server:
            return "AI Access help is available on a Data Relay Link server.\n"
        return (
            "AI Access\n"
            "=========\n\n"
            "WHITELIST-only, deny-by-default authorization for authenticated AI Identities.\n"
            "AI Identity authentication is separate from AI Access authorization.\n"
            "Display name alone is not a verified identity.\n\n"
            "Lifecycle:\n"
            "  1. Configure MCP Server connectivity and, if needed, local Server execution\n"
            "  2. Connect and authenticate an AI Identity\n"
            "  3. Choose built-in permissions, or a custom Permission Object / Permission Group\n"
            "  4. Create an AI Access Rule binding Identity → Destination → Permission\n"
            "  5. Test / explain, then review the Access Log\n\n"
            "Guided path:\n"
            "  menu → AI Access → MCP Server Settings\n\n"
            "Everyday commands:\n"
            "  set mcp-server\n"
            "  set ai-identity <NAME>\n"
            "  set ai-access\n"
            "  show ai-identities\n"
            "  set permission-object <NAME> permissions <PERM>[,PERM...]\n"
            "  set permission-group <NAME> members <PO>[,PO...]\n"
            "  set ai-access <RULE> source <IDENTITY> \\\n"
            "      destination <DEST> permission <PERM|GROUP> enabled\n"
            "  set ai-access <RULE> enabled|disabled\n"
            "  set ai-access <RULE> execution host-default\n"
            "  set ai-access <RULE> job-timeout <seconds|inherit>\n"
            "  set ai-access enabled|disabled\n"
            "The final enabled|disabled form controls global enforcement; it does not create or change a Rule.\n"
            "The Rule-local enabled|disabled form changes only that Rule. Reserved global tokens enabled and disabled cannot be Rule names.\n"
            "  test ai-access source <IDENTITY> destination <DEST> permission <PERM>\n"
            "  show ai-access\n"
            "  show ai-access-log\n"
            "  show ai-access-log identity <IDENTITY>\n"
            "  show ai-access-log destination <DESTINATION>\n"
            "  show ai-access-log permission <PERMISSION>\n"
            "Each supplied filter requires its value; omit filters to list all entries.\n"
        )
    if topic == "system":
        client, server = role_parts(role)
        if client and not server:
            intro = "Operate Data Relay Link itself: updates, diagnostics and Agent system operations."
        else:
            intro = "Operate Data Relay Link itself: status, settings, backup, updates, and diagnostics."
        lines = [
            "System",
            "======",
            "",
            intro,
            "",
            "Guided path:",
            "  menu → System",
            "",
            "Everyday commands:",
            "  show status",
            *(["  system status"] if server else []),
            "  system version",
            "  system diagnostics",
            "  system support-bundle",
            "  system update product",
            "  system update engine",
            "  system uninstall",
        ]
        if server:
            lines.extend(
                [
                    "  system update check-engine",
                    "  system backup",
                    "  system backup validate <PATH>",
                    "  system restore <PATH> [withdraw-execution]",
                    "  system revisions",
                    "  system revision <REVISION>",
                    "  system diff <REVISION_A> <REVISION_B>",
                    "  system rollback <REVISION>",
                    "  system audit",
                    "  system export configuration <PATH>",
                    "  test configuration <PATH|->",
                    "  system diff configuration <PATH|->",
                    "  system apply configuration <PATH|->",
                    "  set ai-identity <NAME> rotate",
                    "  set ai-identity <NAME> revoke",
                    "  set ai-identity <NAME> authentication static-bearer",
                    "  set ai-identity <NAME> authentication oauth",
                    "  set ai-identity <IDENTITY> approve <PENDING-ID>",
                    "  set ai-identity <IDENTITY> deny <PENDING-ID>",
                    "  system diagnostics mcp",
                    "  set mcp-server hostname <FQDN>",
                    "  set mcp-server mode <auto-acme|user-certificate>",
                    "  set mcp-server contact-email <EMAIL>",
                    "  set mcp-server acme-environment <production|staging>",
                    "  set mcp-server acme-directory <URL>",
                    "  unset mcp-server",
                    "  unset mcp-server purge",
                    "  system certificate issue",
                    "  system certificate import <CERT> <KEY> [CHAIN]",
                    "  system certificate renew",
                    "  system certificate status",
                    "  system certificate preflight",
                    "  system certificate remote-service status",
                    "  system certificate remote-service wildcard set cloudflare [staging]",
                    "  system certificate remote-service wildcard status",
                    "  system certificate remote-service wildcard check",
                    "  system certificate remote-service wildcard renew",
                    "  system certificate remote-service wildcard remove",
                    "  system certificate remote-service issue <FQDN> [auto-renew]",
                    "  system certificate remote-service renew <FQDN> <REVISION> [auto-renew]",
                    "  system certificate remote-service import <CERT> <KEY> [CHAIN]",
                    "  system certificate remote-service import-origin-trust <NAME> <CA>",
                    "  system certificate remote-service rollback <SCOPE> <REVISION>",
                    "  system certificate remote-service revoke <SCOPE> <REVISION>",
                    "  set server public-hostname <FQDN>",
                    "  set server bootstrap-hostname <FQDN>",
                    "  set server publication-domain <FQDN>",
                    "  set server web-publishing <enabled|disabled> [review]",
                ]
            )
        if client:
            lines.extend(
                [
                    "  system info",
                    "  system pause",
                    "  system resume",
                    "  system restart",
                    "  system autostart",
                    "  system autostart enable",
                    "  system autostart disable",
                    "  system synchronize",
                    "  system export configuration <PATH>",
                    "  test configuration <PATH|->",
                    "  system diff configuration <PATH|->",
                    "  system apply configuration <PATH|->",
                ]
            )
        return "\n".join(lines) + "\n"
    if topic in ("command", "commands"):
        return commands_help(role)
    return None


def commands_help(role):
    """Complete expert action-first command reference from COMMANDS."""
    lines = [
        "Command reference",
        "=================",
        "",
        "Grammar: <action> <resource> [target] [value]",
        "",
        "Every public non-hidden command for this host role:",
        "",
    ]
    by_root = {}
    for cmd in COMMANDS:
        if cmd.get("hidden"):
            continue
        if not role_allows(cmd["roles"], role):
            continue
        root = cmd["path"][0]
        by_root.setdefault(root, []).append(cmd)
    root_order = [name for name, _roles, _cat, _sum in ROOTS]
    seen = set()
    for root in root_order:
        cmds = by_root.get(root)
        if not cmds:
            continue
        seen.add(root)
        for cmd in cmds:
            lines.append("  %s" % usage_line(cmd))
        lines.append("")
    for root, cmds in by_root.items():
        if root in seen:
            continue
        for cmd in cmds:
            lines.append("  %s" % usage_line(cmd))
        lines.append("")
    lines.append("Details for one command: help <command words>, for example: help set ai-access")
    if (role or "").strip().lower() in ("unknown", "uninstalled"):
        lines.extend(["", "Role-specific commands are unavailable until installation state is known.",
                      "Run: system diagnostics"])
    return "\n".join(lines).rstrip() + "\n"


def resource_help(root, role):
    rows = subcommands(root, role)
    if not rows:
        return None
    title = "%s" % root
    lines = [title, "=" * len(title), ""]
    summary = None
    for name, roles, _category, text in ROOTS:
        if name == root and role_allows(roles, role):
            summary = text
    if root == "system":
        client, server = role_parts(role)
        if client and not server:
            summary = "Updates, diagnostics and Agent system operations"
        elif server and not client:
            summary = "Updates, backup, restore, diagnostics and system operations"
    if summary:
        lines.extend([summary, ""])
    lines.append("Usage:")
    for cmd in COMMANDS:
        if cmd["path"][0] != root or len(cmd["path"]) < 2:
            continue
        if cmd.get("hidden"):
            continue
        if not role_allows(cmd["roles"], role):
            continue
        lines.append("  %s" % usage_line(cmd))
    lines.append("")
    lines.append("Actions:")
    lines.extend(_fmt_rows(rows))
    destructive = [
        " ".join(cmd["path"])
        for cmd in COMMANDS
        if cmd["path"][0] == root
        and is_destructive(cmd)
        and not cmd.get("hidden")
        and role_allows(cmd["roles"], role)
    ]
    if destructive:
        lines.extend(["", "Destructive:", "  " + ", ".join(destructive)])
    return "\n".join(lines) + "\n"


# --- U-013: destructive label vs exact impact ---------------------------------
# "This command is destructive." is reserved for commands that delete or
# overwrite state. Everything else that changes state prints an exact
# "Impact:" description instead (what changes, what is kept, who is affected).
_DESTRUCTIVE_EXTRA = frozenset({
    ("unset", "remote-access", "policy"),
    ("unset", "internet-access", "policy"),
    ("unset", "ai-access", "policy"),
    ("system", "restore"),
})

_IMPACT_RISK_FALLBACK = {
    "outage": "May interrupt active connections while it is applied.",
    "security_change": "Changes access or security configuration.",
    "security_widening": "Can broaden access; a y/N confirmation may be required.",
}

_SET_OBJECT_IMPACT = (
    "Creates or edits a %s; rules that reference it use the new definition. "
    "Edits that broaden or materially narrow access ask for y/N confirmation "
    "first. Nothing is deleted."
)

_IMPACT_BY_PATH = {
    ("system", "restore"): (
        "Check the archive first with: system backup validate <FILE> (read-only). "
        "Replaces the current server state with the archive contents (a "
        "pre-restore snapshot is taken first) and restarts services. Credentials, "
        "access settings and the local execution approval can change to what the archive "
        "holds; each such effect asks for confirmation."
    ),
    ("unset", "enrollment"): (
        "Active enrollment (pending or bound): withdraws its approval, so the code can no longer "
        "enroll a host; this is not deleting history. Completed, expired or revoked enrollment: "
        "removes only the retained record. Running it again after it succeeded finds no active "
        "enrollment and may remove the retained record instead; check with: show enrollments."
    ),
    ("system", "execution"): (
        "status only reads the stored approval and does not verify that a command really runs. "
        "configure approves the local accounts, roots and default directory for AI command "
        "execution. withdraw removes that approval, so AI command execution stops until it is "
        "configured again. To check real behavior, use: test ai-access (read-only)."
    ),
    ("system", "update", "product"): (
        "Replaces the installed management software and restarts services; "
        "active connections may be interrupted. Agent enrollment, the CA, "
        "tokens and ports are not changed."
    ),
    ("system", "update", "engine"): (
        "Replaces the Relay Engine (FRP) binary and restarts it; active "
        "connections may be interrupted."
    ),
    ("system", "pause"): (
        "Stops the local relay runtime and disables automatic startup, so "
        "access through this Agent is interrupted until system resume. "
        "Identity, registration, Remote Service definitions and Server "
        "reservations are kept."
    ),
    ("system", "restart"): (
        "Restarts the local relay runtime; active connections may be "
        "interrupted. Identity, Remote Service definitions, public ports and "
        "Server registration are kept."
    ),
    ("system", "autostart", "disable"): (
        "The Agent will not start automatically after the next boot; the "
        "running Agent is not stopped. Use system autostart enable to undo."
    ),
    ("system", "synchronize"): (
        "Allocates pending endpoints, applies earlier requested deletes (those Remote "
        "Services are removed from this Agent Host now) and activates Remote Services; "
        "activation may interrupt active connections. A summary of what is pending is "
        "printed before it applies."
    ),
    ("system", "rollback"): (
        "Re-applies a prior configuration revision after validation, diff and "
        "y/N confirmation; the runtime is re-activated and reverted "
        "automatically if activation fails."
    ),
    ("system", "apply", "configuration"): (
        "Validates and atomically applies the ConfigurationBundle after diff "
        "and y/N confirmation; the applied configuration can broaden access."
    ),
    ("unset", "mcp-server"): (
        "Clears the MCP TLS intent and removes the public MCP route; the "
        "DRLink-owned certificate and ACME account material is kept. Active "
        "MCP/OAuth connections may be interrupted."
    ),
    ("system", "certificate", "issue"): (
        "Issues and activates the MCP certificate; activation may interrupt "
        "MCP connections. The previous valid certificate is kept if "
        "activation fails."
    ),
    ("system", "certificate", "import"): (
        "Imports and activates the supplied MCP certificate after validation; "
        "activation may interrupt MCP connections."
    ),
    ("system", "certificate", "renew"): (
        "Renews and activates the MCP certificate when due; activation may "
        "interrupt MCP connections. The previous valid certificate is kept if "
        "renewal fails."
    ),
    ("set", "remote-service"): (
        "A new name creates a Remote Service; an existing name edits it. "
        "Editing or disabling can "
        "interrupt connections that use it."
    ),
    ("set", "remote-access", "disabled"): (
        "Turns Remote Access enforcement off; the saved mode and rules are "
        "kept, but effective access becomes ALLOW ALL until it is enabled "
        "again."
    ),
    ("set", "internet-access", "enabled"): (
        "Turns Internet Access enforcement back on using the saved rules; "
        "traffic that matches them may be allowed again."
    ),
    ("set", "internet-access", "disabled"): (
        "Turns Internet Access enforcement off; saved rules are kept, but "
        "effective access becomes DENY ALL, which can cause an access outage."
    ),
    ("set", "ai-access", "enabled"): (
        "Turns AI Access enforcement back on using the saved rules; "
        "operations that match them may be authorized again."
    ),
    ("set", "ai-access", "disabled"): (
        "Turns AI Access enforcement off; saved rules are kept, but "
        "effective access becomes DENY ALL, which can interrupt AI/MCP "
        "operations."
    ),
    ("unset", "remote-access", "policy"): (
        "Removes the Remote Access mode and all of its rules; effective "
        "access becomes ALLOW. Always asks for y/N confirmation."
    ),
    ("unset", "internet-access", "policy"): (
        "Removes the Internet Access mode and all of its rules; effective "
        "access becomes DENY ALL. Always asks for y/N confirmation."
    ),
    ("unset", "ai-access", "policy"): (
        "Removes the AI Access mode and all of its rules; effective access "
        "becomes DENY ALL. Always asks for y/N confirmation."
    ),
}


def is_destructive(cmd):
    """True only for commands that delete or overwrite state."""
    path = tuple(cmd["path"])
    return cmd.get("risk") == "irreversible" or path in _DESTRUCTIVE_EXTRA


def command_impact(cmd):
    """Exact impact sentence for state-changing commands that are not purely
    destructive deletes; empty string when nothing more needs to be said."""
    path = tuple(cmd["path"])
    if path in _IMPACT_BY_PATH:
        return _IMPACT_BY_PATH[path]
    if is_destructive(cmd) or not cmd.get("destructive"):
        return ""
    if path[0] == "set" and len(path) == 2 and (
        path[1].endswith("-object") or path[1].endswith("-group")
    ):
        return _SET_OBJECT_IMPACT % path[1].replace("-", " ")
    if path[0] == "set" and len(path) == 2 and path[1].endswith("-access"):
        return (
            "Creates or edits one %s rule. Edits that broaden or materially "
            "narrow access ask for y/N confirmation first; no rule is deleted."
            % path[1].replace("-", " ").title().replace("Ai ", "AI ")
        )
    if path[0] == "unset" and len(path) == 2 and path[1].endswith("-access"):
        return (
            "Removes one %s rule. Removals that broaden or materially narrow "
            "access ask for y/N confirmation first; re-create the rule to "
            "undo it." % path[1].replace("-", " ").title().replace("Ai ", "AI ")
        )
    return _IMPACT_RISK_FALLBACK.get(cmd.get("risk"), "")


_RISK_PLAIN = {
    "security_change": "changes access or security settings",
    "security_widening": "can broaden access",
    "outage": "may interrupt active connections or services",
    "irreversible": "cannot be undone",
    "metadata": "changes labels or descriptions only",
}
# These ask only in a terminal: they stop the product, or replace all of its state.
_ASKS_ONLY_IN_A_TERMINAL = {("system", "restore"), ("system", "uninstall"), ("system", "update", "rollback"),
                            ("system", "execution")}


def accepts_yes(cmd):
    """Whether ``--yes`` answers the question of this command."""
    return cmd.get("confirmation", "none") != "none" and tuple(cmd["path"]) not in _ASKS_ONLY_IN_A_TERMINAL


def _automation(cmd):
    import drlink_cli_json

    rows = []
    if tuple(cmd["path"]) in drlink_cli_json.BUILDERS:
        rows.append(("--json", "One JSON object instead of text"))
    if accepts_yes(cmd):
        rows.append(("--yes", "Answer the question with yes; what changes is still shown"))
    return rows


_CONFIRM_PLAIN = {
    "y_n": "asks y/N before it applies",
    "conditional_y_n": "asks y/N only when the change broadens or narrows access",
}


# Decision-first lead paragraph (rendered right after the one-line summary) and
# per-command presentation overrides.  Wording only: no command, argument or behavior changes.
_HELP_LEAD = {
    ("show", "managed-services"): (
        "Managed Services are the Remote Services of ALL Managed Hosts, listed Server-wide. "
        "For one host: show managed-host <HOST> remote-services. "
        "On an Agent Host the same objects, for that host only, are called Remote Services: show remote-services."
    ),
    ("show", "remote-services"): (
        "Lists the Remote Services of THIS Agent Host only. "
        "On the Server the Remote Services of all Managed Hosts are called Managed Services: show managed-services."
    ),
    ("show", "managed-hosts"): (
        "Lists ALL Managed Hosts enrolled with this Server, not this host alone. "
        "For the state of this host itself: show status."
    ),
    ("show", "status"): (
        "Summary of THIS host in its installed role. More detail: system status (Server only) or "
        "system info (Agent only, connection information). All enrolled hosts: show managed-hosts (Server); "
        "this host's services: show remote-services (Agent)."
    ),
    ("system", "status"): (
        "Server only. Detailed status of THIS Server plus its read-only settings; show status is the shorter "
        "summary. Hosts managed by this Server: show managed-hosts."
    ),
    ("system", "info"): (
        "Agent only. Connection information of THIS Agent Host; show status is the status summary. "
        "On a Server use: system status."
    ),
    ("set", "ai-access"): (
        "Creates or edits ONE rule: a new name creates it, an existing name edits it. Changing the destination "
        "REPLACES the old destination; nothing else is deleted. To switch the whole AI Access policy instead, "
        "use set ai-access enabled|disabled, which affects every rule. Next: show ai-access, then test ai-access."
    ),
    ("unset", "managed-host"): (
        "Three different actions. unset managed-host <HOST> retires the Managed Host (Server trust and inventory "
        "are removed). unset managed-host <HOST> group <GROUP> removes only that group membership; the host, its "
        "Remote Services and ports stay. unset managed-host <HOST> remote-service <NAME> queues deletion of one "
        "Remote Service; the host stays enrolled."
    ),
    ("test", "internet-access"): (
        "Source and service are registered names (Network Object or Group, Service Object or Group), not IP/CIDR "
        "or protocol:port. Destination is a registered name, a literal IP address or hostname. It only prints the "
        "policy decision: it opens no connection and changes nothing."
    ),
    ("system", "certificate", "remote-service", "revoke"): (
        "Local only: this Server stops using the certificate and removes its private key. Names that no other "
        "certificate covers stop being served. It does NOT revoke the certificate at the CA."
    ),
    ("system", "certificate", "remote-service", "rollback"): (
        "Serves the previous certificate of this scope again. Existing connections stay."
    ),
}

_HELP_USAGE = {
    ("test", "internet-access"): (
        "test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>"
    ),
}

_RISK_PLAIN_BY_PATH = {
    ("unset", "managed-host"): (
        "retirement cannot be undone; the group form only changes membership and "
        "the remote-service form queues one deletion"
    ),
}


def _plain(table, token):
    text = table.get(str(token))
    return " (%s)" % text if text else ""


# What each fixed choice of a command does. "?" shows it beside the choice; a
# choice that is a command of its own uses that command's summary.
_CHOICE_SUMMARY = {
    ("set", "server"): {
        "public-hostname": "Public name of this Server",
        "bootstrap-hostname": "Name used in installation commands; the public name when unset",
        "publication-domain": "Domain below which web services get their names",
        "web-publishing": "enabled or disabled: serve web services by hostname on 443 (and 80)",
    },
    ("unset", "server"): {
        "public-hostname": "Clear the public name of this Server",
        "bootstrap-hostname": "Use the public name in installation commands again",
        "publication-domain": "Clear the domain of automatic web names",
    },
    ("set", "enrollment"): {
        "zero-touch": "One command to paste on the new host; valid 1 hour by default, 24 hours at most",
        "manual": "An Enrollment Code for the interactive installer; valid 30 days at most",
    },
    ("set", "mcp-server"): {
        "hostname": "Public name AI clients connect to",
        "mode": "How the public certificate is obtained",
        "contact-email": "Address given to the certificate authority",
        "acme-environment": "Production or test certificate authority",
        "acme-directory": "Address of another ACME certificate authority",
    },
    ("system", "diagnostics"): {
        "control-plane": "Configuration database and stored state",
        "runtime": "Services, ports and connections of this host",
        "mcp": "AI connection endpoint and its certificate",
    },
    ("system", "certificate"): {
        "remote-service": "Certificates of the web services published by hostname",
    },
    ("system", "backup"): {
        "encrypted": "Encrypt the archive with a passphrase you type",
    },
    ("system", "restore"): {
        "withdraw-execution": "Restore without any approval for AI commands; approve again afterwards",
    },
    ("system", "certificate", "remote-service", "issue"): {
        "auto-renew": "Renew it by itself before it expires",
    },
    ("system", "certificate", "remote-service", "renew"): {
        "auto-renew": "Renew it by itself from now on",
    },
    ("system", "certificate", "remote-service", "wildcard", "set"): {
        "cloudflare": "The DNS provider of the domain; it asks for the API token",
        "staging": "Use the test certificate authority; browsers do not trust it",
    },
    ("show", "network-object"): {"references": "What uses it"},
    ("show", "network-group"): {"references": "What uses it"},
    ("show", "service-object"): {"references": "What uses it"},
    ("show", "service-group"): {"references": "What uses it"},
    ("system", "execution"): {
        "status": "Show which OS accounts are approved; not a live test",
        "configure": "Choose and approve existing OS accounts; asks before it applies",
        "withdraw": "Withdraw the approval; AI commands and file work are then refused",
        "exception": "Server: hosts whose Agent knows no approvals; status, approve <HOST> or withdraw <HOST>",
    },
    ("set", "ai-identity"): {
        "rotate": "Replace the credential; the old one stops working",
        "revoke": "End this Identity's access",
        "authentication": "Choose how the AI client signs in",
        "oauth-redirect": "Set the allowed OAuth redirect address",
        "approve": "Accept a waiting OAuth registration request",
        "deny": "Refuse a waiting OAuth registration request",
    },
    ("set", "managed-host"): {
        "group": "Put the host into a Managed Host Group",
        "remote-service": "Create, change or move a Remote Service of the host",
    },
    ("unset", "managed-host"): {
        "group": "Take the host out of a Managed Host Group",
        "remote-service": "Remove a Remote Service of the host",
    },
    ("show", "managed-host"): {
        "remote-services": "Its Remote Services and their state",
        "agent": "Its Agent version and connection",
        "addresses": "Its reported network addresses",
    },
}

# What to enter after a field name. An entry for one command wins.
_FIELD_SUMMARY = {
    "expires": "24h, 7d, a time with offset (RFC 3339) or never; WHITELIST Rules only",
    "enabled": "switch on",
    "disabled": "switch off; the definition stays",
    "members": "names, separated by commas",
    ("set", "remote-access", "source"): "Network Object or Network Group the visitor connects from",
    ("set", "remote-access", "destination"): "Managed Host, Network Object or Network Group that is reached",
    ("set", "remote-access", "service"): "Service Object or Service Group",
    ("set", "internet-access", "source"): "Managed Host, Network Object or Network Group that connects out",
    ("set", "internet-access", "destination"): "Network Object or Network Group on the Internet",
    ("set", "internet-access", "service"): "Service Object or Service Group (TCP, HTTP, HTTPS)",
    ("set", "ai-access", "source"): "AI Identity",
    ("set", "ai-access", "destination"): "Managed Host, Network Group, managed-hosts:trusted or server:self",
    ("set", "ai-access", "permission"): "Permission Object or Permission Group",
    ("set", "ai-access", "paths"): "absolute paths files may be used in, such as '/srv/**', separated by commas",
    ("set", "ai-access", "accounts"): "OS accounts commands may run as, separated by commas",
    ("set", "ai-access", "job-timeout"): "seconds an asynchronous job may run, 1 to 86400, or inherit",
    ("set", "ai-access", "default-account"): "the one of these accounts used when none is named",
    ("set", "network-object", "value"): "address, prefix (192.0.2.0/24) or name, as the type says",
    ("set", "service-object", "port"): "TCP or UDP port, 1 to 65535",
    ("set", "permission-object", "permissions"): "permission names, separated by commas",
    ("set", "remote-service", "destination"): "this-host, or a Network Object this Agent can reach",
    ("set", "remote-service", "service"): "Service Object",
    ("set", "remote-service", "hostname"): "auto, or a name below the publication domain",
    ("set", "remote-service", "origin-host"): "Host header the application expects",
    ("set", "remote-service", "origin-tls-name"): "name in the application's own certificate",
    ("set", "remote-service", "origin-trust"): "imported CA that signed the application's certificate",
}


def choice_summary(path, choice):
    """One line for one fixed choice after ``path``; empty when it says it itself."""
    text = _CHOICE_SUMMARY.get(tuple(path), {}).get(choice)
    if text is None:
        child = find(list(path) + [choice])
        text = child["summary"] if child and len(child["path"]) == len(path) + 1 else ""
    return text


def field_summary(path, field):
    return _FIELD_SUMMARY.get(tuple(path) + (field,)) or _FIELD_SUMMARY.get(field) or "value"


def command_help(cmd):
    title = " ".join(cmd["path"])
    path_key = tuple(cmd["path"])
    lines = [title, "=" * len(title), "", "Usage:", "  %s" % _HELP_USAGE.get(path_key, usage_line(cmd)), ""]
    lines.append(cmd["summary"])
    if _HELP_LEAD.get(path_key):
        lines.extend(["", _HELP_LEAD[path_key]])
    if cmd["detail"]:
        lines.extend(["", cmd["detail"]])
    impact = command_impact(cmd)
    if impact:
        lines.extend(["", "Impact: %s" % impact])
    help_args = cmd.get("help_args", cmd["args"])
    if help_args:
        rows = []
        for arg in help_args:
            complete = arg["complete"]
            if isinstance(complete, (list, tuple)):
                rows.append((arg["name"], "one of: %s" % ", ".join(complete)))
            else:
                rows.append((arg["name"], "required" if arg["required"] else "optional"))
        lines.extend(["", "Arguments:"])
        lines.extend(_fmt_rows(rows))
        for arg in help_args:
            if isinstance(arg["complete"], (list, tuple)):
                rows = [(str(c), choice_summary(cmd["path"], str(c))) for c in arg["complete"]]
                if all(text for _name, text in rows):
                    lines.extend(["", "%s:" % arg["name"]])
                    lines.extend(_fmt_rows(rows))
    if cmd.get("tail_fields"):
        rows = []
        for field, choices in cmd["tail_fields"].items():
            description = "one of: %s" % ", ".join(choices) if isinstance(choices, list) else field_summary(cmd["path"], field)
            rows.append((field, description))
        lines.extend(["", "Fields after the name:"])
        lines.extend(_fmt_rows(rows))
    # Only explicitly documented automation exceptions are visible. Retired
    # backend flags remain hidden and must never appear in operator help.
    shown_flags = [flag for flag in cmd["flags"] if not flag.get("hidden")]
    if shown_flags:
        rows = []
        for flag in shown_flags:
            label = flag["name"]
            if flag["arity"] != 0 and flag.get("metavar"):
                label = "%s %s" % (flag["name"], flag["metavar"])
            bits = []
            if flag.get("description"):
                bits.append(flag["description"])
            elif flag["arity"] == 0:
                bits.append("boolean switch")
            elif flag["choices"]:
                bits.append("one of: %s" % "|".join(flag["choices"]))
            else:
                bits.append("value")
            if flag.get("effect"):
                bits.append("effect: %s" % flag["effect"])
            if flag.get("risk") and flag["risk"] != "none":
                bits.append("risk: %s" % flag["risk"])
            if flag.get("examples"):
                bits.append("e.g. %s" % ", ".join(flag["examples"]))
            rows.append((label, "; ".join(bits)))
    else:
        rows = []
    rows += _automation(cmd)
    if rows:
        lines.extend(["", "Automation options:"])
        lines.extend(_fmt_rows(rows))
    if cmd.get("risk") and cmd["risk"] != "none":
        risk_plain = _plain(_RISK_PLAIN, cmd["risk"])
        if path_key in _RISK_PLAIN_BY_PATH:
            risk_plain = " (%s)" % _RISK_PLAIN_BY_PATH[path_key]
        lines.extend(["", "Risk: %s%s" % (cmd["risk"], risk_plain)])
    if cmd.get("confirmation") and cmd["confirmation"] != "none":
        lines.extend(["", "Confirmation: %s%s" % (cmd["confirmation"], _plain(_CONFIRM_PLAIN, cmd["confirmation"]))])
    elif cmd.get("risk") == "outage":
        lines.extend(["", "Confirmation: none (starts at once, without a question)"])
    if cmd["examples"]:
        lines.extend(["", "Examples:"])
        for item in cmd["examples"]:
            lines.append("  %s" % item)
    if is_destructive(cmd):
        lines.extend(["", "This command is destructive."])
    return "\n".join(lines) + "\n"


WORKFLOWS = (
    (
        "Connect a Managed Host",
        (
            "set enrollment zero-touch",
            "show enrollments",
            "show managed-hosts",
            "show managed-host <HOST>",
        ),
        "Zero-Touch enrollment is the recommended path. Use "
        "'set enrollment bulk' for bounded multi-ticket issuance "
        "(max 10 per request, max 10 active unused). "
        "Remote Services are created on the Agent Host through 'sudo drlink'; "
        "the Server manages their public endpoints.",
        "server",
    ),
    (
        "Create a Remote Service — Agent Host",
        (
            "set remote-service ssh-access destination this-host service ssh enabled",
            "show remote-service ssh-access",
            "show remote-services",
        ),
        "Remote Services are owned by the Agent Host. The Server allocates "
        "the public endpoint when the Agent is connected.",
        "agent",
    ),
    (
        "Remote Access BLACKLIST",
        (
            "set remote-access block-partner mode blacklist source partner-office destination ubuntu-prod service ssh enabled",
            "test remote-access source partner-office destination ubuntu-prod service ssh",
        ),
        "Remote Access uses explicit BLACKLIST or WHITELIST mode with "
        "Network Objects / Groups and Service Objects / Groups — not legacy ordered ALLOW/DENY row evaluation.",
        "server",
    ),
    (
        "Internet Access WHITELIST",
        (
            "set internet-access github-https mode whitelist source ubuntu-prod destination github service https enabled",
            "test internet-access source ubuntu-prod destination github service https",
        ),
        "Internet Access is deny-by-default and supports explicit WHITELIST mode only.",
        "server",
    ),
    (
        "AI Access lifecycle",
        (
            "set ai-identity automation-bot",
            "set permission-object exec-only permissions command-exec",
            "set ai-access allow-exec source automation-bot destination ubuntu-prod permission exec-only enabled",
            "test ai-access source automation-bot destination ubuntu-prod permission command-exec",
            "show ai-access",
            "show ai-access-log",
        ),
        "Authenticate the AI Identity before authorization. Built-in permission profiles or custom Permission Objects/Groups are supported.",
        "server",
    ),
    (
        "ConfigurationBundle",
        (
            "test configuration drlink.yaml",
            "system diff configuration drlink.yaml",
            "system apply configuration drlink.yaml",
            "system export configuration exported.yaml",
        ),
        "File or stdin ('-') input is supported. Apply validates, tests, "
        "diffs, confirms, then commits atomically.",
        "any",
    ),
    (
        "Routine maintenance — Server",
        (
            "system diagnostics",
            "system backup",
            "system update product",
            "system support-bundle",
            "system version",
        ),
        "'system update engine' updates the upstream Relay Engine (FRP) binary separately. "
        "Use 'system update check-engine' to check upstream releases.",
        "server",
    ),
    (
        "Routine maintenance — Agent Host",
        (
            "system diagnostics",
            "system support-bundle",
            "system version",
            "system synchronize",
        ),
        "Agent Host maintenance focuses on local diagnostics and Server synchronization.",
        "agent",
    ),
)


def workflow_help(role):
    client, server = role_parts(role)
    if not client and not server:
        return ""
    lines = ["Common workflows", "================", ""]
    for title, steps, note, scope in WORKFLOWS:
        if scope == "server" and not server:
            continue
        if scope == "agent" and not client:
            continue
        lines.append(title)
        lines.append("-" * len(title))
        for step in steps:
            lines.append("  %s" % step)
        if note:
            lines.extend(["", "  %s" % note])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"




def parity_paths(role):
    """Canonical command paths that discovery surfaces must expose."""
    return [
        " ".join(cmd["path"])
        for cmd in COMMANDS
        if role_allows(cmd["roles"], role) and not cmd.get("hidden")
    ]


def suggestion_roots(role):
    """Root tokens used for 'Did you mean' suggestions (canonical first)."""
    return list(roots_for_role(role))


def shell_usage_lines(role):
    """Compact usage bullets for ``drlink --help`` / unknown-command recovery."""
    lines = [
        "Canonical grammar:",
        "  <action> <resource> [target] [value]",
        "",
        "Design: action-first · guided domains · no user-facing --options",
        "",
        "Guided UI:  menu",
        "Commands:   help commands",
        "Discovery:  ?  (executable roots; not domain work areas)",
        "",
    ]
    for root, summary in root_rows(role):
        actions = [name for name, _desc in subcommands(root, role)]
        if not actions:
            lines.append("  %s" % root)
            continue
        if len(actions) <= 4:
            lines.append("  %s %s" % (root, " | ".join(actions)))
        else:
            lines.append(
                "  %s %s | ..."
                % (root, " | ".join(actions[:4]))
            )
        _ = summary
    return lines


# --- Guided navigation tree (task domains; not flat parser verbs) ---------
# Each entry: (action_id, label, description, kind, target)
# kind: submenu | command | workflow | exit | back | help
# target: submenu key | canonical command string | workflow id | None

NAVIGATION_TREE = {
    # Single Agent Host menu SSOT (v2.4). Do not expose a second client.system
    # tree as a competing root. Agent lifecycle stays under Agent; generic
    # operational items live under System (parity with Server).
    "client": (
        (
            "client_remote_services",
            "Remote Services",
            "Create and manage Remote Services on this Agent Host",
            "submenu",
            "client.remote_services",
        ),
        (
            "client_agent",
            "Agent",
            "Pause, resume, restart and autostart",
            "submenu",
            "client.agent",
        ),
        (
            "client_configuration",
            "Configuration",
            "Test, diff, apply and export ConfigurationBundle",
            "submenu",
            "client.configuration",
        ),
        (
            "client_system",
            "System",
            "Status, connection, diagnostics, updates and support",
            "submenu",
            "client.system",
        ),
        ("client_help", "Help", "", "help", None),
        ("exit", "Exit", "", "exit", None),
    ),
    "client.remote_services": (
        ("client_rs_list", "List Remote Services", "View configured services and their activation status.", "command", "show remote-services"),
        ("client_rs_create", "Create Remote Service", "Create a new Agent-owned service and review its endpoint settings.", "workflow", "create_remote_service"),
        ("client_rs_manage", "Manage Remote Service", "Review or change an existing service, destination or activation.", "workflow", "manage_remote_service"),
        ("back", "Back", "", "back", None),
    ),
    "client.agent": (
        ("client_agent_show", "Show Agent", "Show Agent state and version.", "command", "show agent"),
        ("client_sys_pause", "Pause", "Pause the Agent runtime; active connections may be interrupted.", "command", "system pause"),
        ("client_sys_resume", "Resume", "Restore automatic startup and start the Agent.", "command", "system resume"),
        ("client_sys_restart", "Restart", "Restart the Agent runtime; active connections may be interrupted.", "command", "system restart"),
        ("client_sys_autostart", "Autostart", "Enable or disable Agent startup after the next boot.", "submenu", "client.agent.autostart"),
        ("client_sync", "Synchronize Remote Services", "Pull the current Server Remote Service catalog.", "command", "system synchronize"),
        ("back", "Back", "", "back", None),
    ),
    "client.agent.autostart": (
        ("autostart_status", "Show Autostart", "Show the current startup setting.", "command", "system autostart"),
        ("autostart_enable", "Enable Autostart", "Start the Agent automatically after the next boot.", "command", "system autostart enable"),
        ("autostart_disable", "Disable Autostart", "Prevent automatic startup after the next boot; the current runtime keeps running.", "command", "system autostart disable"),
        ("back", "Back", "", "back", None),
    ),
    "client.configuration": (
        ("client_cfg_test", "Test Configuration", "Validate a ConfigurationBundle without applying it.", "command", "test configuration"),
        ("client_cfg_diff", "Diff Configuration", "Compare a bundle with the current Agent configuration.", "command", "system diff configuration"),
        ("client_cfg_apply", "Apply Configuration", "Review and apply a validated ConfigurationBundle.", "command", "system apply configuration"),
        ("client_cfg_export", "Export Configuration", "Export the current configuration as a ConfigurationBundle.", "command", "system export configuration"),
        ("back", "Back", "", "back", None),
    ),
    "client.services": (
        ("client_svc_list", "List Remote Services", "View configured services and their activation status.", "command", "show remote-services"),
        ("client_svc_add", "Create Remote Service", "Create a new Agent-owned service and review its endpoint settings.", "workflow", "create_remote_service"),
        ("back", "Back", "", "back", None),
    ),
    "client.system": (
        ("client_sys_status", "Status", "Show overall product and connection state.", "command", "show status"),
        ("client_sys_info", "Connection Information", "Show the configured Server endpoint and connection details.", "command", "system info"),
        ("client_sys_doctor", "Diagnostics", "Diagnose local configuration and service health.", "command", "system diagnostics"),
        ("client_sys_support", "Support Bundle", "Collect diagnostic information for support.", "command", "system support-bundle"),
        ("client_sys_version", "Version Information", "Show installed product and Relay Engine versions.", "command", "system version"),
        (
            "client_sys_updates",
            "Updates",
            "Update Data Relay Link or Relay Engine",
            "submenu",
            "client.system.updates",
        ),
        ("client_sys_uninstall", "Uninstall Data Relay Link", "Remove Data Relay Link from this host.", "command", "system uninstall"),
        ("back", "Back", "", "back", None),
    ),
    "client.system.updates": (
        ("client_sys_update_product", "Update Data Relay Link", "Download and install a verified Data Relay Link update.", "command", "system update product"),
        ("client_sys_update_engine", "Update Relay Engine", "Download and install a verified Relay Engine update.", "command", "system update engine"),
        ("back", "Back", "", "back", None),
    ),
    "server": (
        (
            "server_hosts",
            "Managed Hosts",
            "Connect and manage Managed Hosts / Agents",
            "submenu",
            "server.hosts",
        ),
        (
            "server_network_objects",
            "Network Objects",
            "IP, CIDR, FQDN Network Objects and Groups",
            "submenu",
            "server.network_objects",
        ),
        (
            "server_service_objects",
            "Service Objects",
            "TCP, UDP and Fixed TCP Service Objects and Groups",
            "submenu",
            "server.service_objects",
        ),
        (
            "server_remote",
            "Remote Access",
            "Remote Access policy rules and tests",
            "submenu",
            "server.remote",
        ),
        (
            "server_internet",
            "Internet Access",
            "Internet Access policy rules and tests",
            "submenu",
            "server.internet",
        ),
        (
            "server_ai",
            "AI Access",
            "MCP Server, AI Identities, Access Rules, Permissions and Log",
            "submenu",
            "server.ai",
        ),
        (
            "server_system",
            "System",
            "Status, settings, backup, updates and diagnostics",
            "submenu",
            "server.system",
        ),
        ("server_help", "Help", "", "help", None),
        ("exit", "Exit", "", "exit", None),
    ),
    "server.hosts": (
        ("server_hosts_list", "List Managed Hosts", "List registered Managed Hosts and their connection state.", "command", "show managed-hosts"),
        ("server_zt", "Connect New Host", "Start the guided Zero-Touch Agent connection flow.", "workflow", "create_zero_touch"),
        ("server_hosts_manage", "Manage Host", "Inspect a host, its services and addresses, or start retirement.", "workflow", "manage_host"),
        ("server_enrollments", "Enrollments", "Create, inspect, revoke or clean up enrollment records.", "submenu", "server.clients.enrollments"),
        ("server_host_groups", "Managed Host Groups", "Organize Managed Hosts into named groups.", "submenu", "server.hosts.groups"),
        ("server_managed_services", "Managed Services", "All Remote Services published by enrolled hosts", "command", "show managed-services"),
        ("back", "Back", "", "back", None),
    ),
    "server.hosts.groups": (
        ("host_groups_list", "List Managed Host Groups", "List groups and their current member counts.", "command", "show managed-host-groups"),
        ("host_groups_create", "Create Managed Host Group", "Create a named group before adding Managed Host membership.", "command", "set managed-host-group"),
        ("host_groups_show", "Show Managed Host Group", "Inspect one group and its current members.", "command", "show managed-host-group"),
        ("host_groups_manage", "Manage membership", "Add a host to a group or remove one membership.", "workflow", "manage_host_group_membership"),
        ("host_groups_edit", "Edit Managed Host Group", "Change the group name or description.", "workflow", "edit_host_group"),
        ("host_groups_delete", "Delete Managed Host Group", "Delete a group after reference checks and confirmation.", "command", "unset managed-host-group"),
        ("back", "Back", "", "back", None),
    ),
    "server.clients": (
        ("server_zt", "Connect a new host", "Start the guided Zero-Touch Agent connection flow.", "workflow", "create_zero_touch"),
        ("server_clients_list", "List Managed Hosts", "List registered Managed Hosts and their connection state.", "command", "show managed-hosts"),
        ("server_clients_manage", "View or manage a host", "Inspect a host, its services and addresses, or start retirement.", "command", "show managed-hosts"),
        ("server_enrollments", "Enrollments", "Create, inspect, revoke or clean up enrollment records.", "submenu", "server.clients.enrollments"),
        ("back", "Back", "", "back", None),
    ),
    "server.clients.groups": (
        ("back", "Back", "", "back", None),
    ),
    "server.network_objects": (
        ("server_no_list", "Network Objects", "List registered IP, CIDR and FQDN Network Objects.", "command", "show network-objects"),
        ("server_no_create", "Create Network Object", "Register a named network target for policy and Remote Service selection.", "command", "set network-object"),
        ("server_ng_list", "Network Groups", "List named groups of Network Objects.", "command", "show network-groups"),
        ("server_ng_create", "Create Network Group", "Create a named group of existing Network Objects.", "command", "set network-group"),
        ("back", "Back", "", "back", None),
    ),
    "server.service_objects": (
        ("server_so_list", "Service Objects", "List named TCP, UDP and Fixed TCP service definitions.", "command", "show service-objects"),
        ("server_so_create", "Create Service Object", "Define a named protocol and port for access rules or Remote Services.", "command", "set service-object"),
        ("server_sg_list", "Service Groups", "List groups of Service Objects.", "command", "show service-groups"),
        ("server_sg_create", "Create Service Group", "Create a named group of existing Service Objects.", "command", "set service-group"),
        ("back", "Back", "", "back", None),
    ),
    "server.objects": (
        ("server_obj_list", "Network Objects", "List registered IP, CIDR and FQDN Network Objects.", "command", "show network-objects"),
        ("server_obj_create", "Create Network Object", "Register a named network target for policy and Remote Service selection.", "command", "set network-object"),
        ("server_og_list", "Network Groups", "List named groups of Network Objects.", "command", "show network-groups"),
        ("back", "Back", "", "back", None),
    ),
    "server.remote": (
        ("server_ra_list", "Rules", "List Remote Access Rules and their Rule-local state.", "command", "show remote-access"),
        ("server_ra_create", "Create Remote Access rule", "Create or edit one Remote Access Rule; this does not change global enforcement.", "command", "set remote-access"),
        ("server_ra_enable", "Enable Enforcement", "Enable global Remote Access enforcement; requests are evaluated against the saved Rules again.", "command", "set remote-access enabled"),
        ("server_ra_disable", "Disable Enforcement (ALLOW ALL)", "Disable global Remote Access enforcement; this means ALLOW ALL: every Remote Access request is allowed and saved Rules are kept but ignored. To turn off one Rule only: set remote-access <RULE> disabled.", "command", "set remote-access disabled"),
        ("server_ra_test", "Test / Explain", "Evaluate a Remote Access request against current policy.", "command", "test remote-access"),
        ("back", "Back", "", "back", None),
    ),
    "server.ai": (
        ("server_ai_mcp", "MCP Server Settings", "Configure MCP Server connectivity and execution", "command", "set mcp-server"),
        ("server_ai_identities", "AI Identities", "List AI Identities and authentication status", "command", "show ai-identities"),
        ("server_ai_connect", "Connect or manage AI Identity", "Connect and authenticate an AI client identity.", "command", "set ai-identity"),
        ("server_ai_rules", "Access Rules", "List AI Access Rules and their Rule-local state.", "command", "show ai-access"),
        ("server_ai_create_rule", "Create or edit Access Rule", "Create or edit one AI Access Rule; this does not change global enforcement.", "command", "set ai-access"),
        ("server_ai_permissions", "Permission Objects / Groups", "Review the permission sets available to AI Access Rules.", "submenu", "server.ai.permissions"),
        ("server_ai_enable", "Enable Enforcement", "Enable global AI Access enforcement; existing Rules remain unchanged.", "command", "set ai-access enabled"),
        ("server_ai_disable", "Disable Enforcement (DENY ALL)", "Disable global AI Access enforcement; this means DENY ALL: every AI Access request is blocked and saved Rules are kept but ignored. This does not edit a Rule. To turn off one Rule only: set ai-access <RULE> disabled.", "command", "set ai-access disabled"),
        ("server_ai_log", "Access Log", "Review recorded AI Access decisions.", "command", "show ai-access-log"),
        ("server_ai_test", "Test / Explain", "Evaluate an AI Access request against current policy.", "command", "test ai-access"),
        ("back", "Back", "", "back", None),
    ),
    "server.ai.permissions": (
        ("server_ai_perm", "Permission Objects", "List named permission sets available to AI Access Rules.", "command", "show permission-objects"),
        ("server_ai_perm_groups", "Permission Groups", "List groups of Permission Objects.", "command", "show permission-groups"),
        ("back", "Back", "", "back", None),
    ),
    "server.clients.enrollments": (
        ("server_enroll_list", "List enrollments", "Review enrollment state and expiration.", "command", "show enrollments"),
        ("server_enroll_create", "Create manual enrollment code", "Issue a code for an operator-controlled Agent enrollment.", "workflow", "create_enrollment"),
        ("server_enroll_bulk", "Create enrollment codes in bulk", "Issue multiple enrollment codes in one reviewed request.", "command", "set enrollment bulk"),
        ("server_enroll_revoke", "Revoke active enrollment", "Revoke an unused active code so it cannot enroll a host.", "workflow", "revoke_enrollment"),
        ("server_enroll_delete", "Delete terminal enrollment record", "Remove an expired, consumed or revoked enrollment record.", "workflow", "delete_enrollment"),
        ("back", "Back", "", "back", None),
    ),
    "server.services": (
        ("server_svc_list", "List Managed Services", "List Server port mappings with host, service, target and status.", "command", "show managed-services"),
        ("back", "Back", "", "back", None),
    ),
    "server.internet": (
        ("server_ia_list", "Rules", "List Internet Access Rules and their Rule-local state.", "command", "show internet-access"),
        ("server_ia_create", "Create Internet Access rule", "Create or edit one Internet Access Rule; this does not change global enforcement.", "command", "set internet-access"),
        ("server_ia_enable", "Enable Enforcement", "Enable global Internet Access enforcement; requests are evaluated against the saved Rules again.", "command", "set internet-access enabled"),
        ("server_ia_disable", "Disable Enforcement (DENY ALL)", "Disable global Internet Access enforcement; this means DENY ALL: every Internet Access request is blocked and saved Rules are kept but ignored. To turn off one Rule only: set internet-access <RULE> disabled.", "command", "set internet-access disabled"),
        ("server_ia_test", "Test / Explain", "Evaluate an Internet Access request against current policy.", "command", "test internet-access"),
        ("back", "Back", "", "back", None),
    ),
    "server.internet.tcp": (
        ("server_egt_list", "Fixed TCP Service Objects", "List Service Objects that reserve a fixed TCP port.", "command", "show service-objects"),
        ("server_egt_create", "Create Fixed TCP Service Object", "Define a named TCP port that Remote Services can publish.", "command", "set service-object"),
        ("back", "Back", "", "back", None),
    ),
    "server.system": (
        ("server_sys_status", "Status", "Show Server health, configured endpoints and runtime state.", "command", "system status"),
        ("server_sys_settings", "Server Settings", "Review or configure Server endpoints and hostnames.", "submenu", "server.system.settings"),
        ("server_sys_backup", "Backup & Restore", "Create backups, validate them, or restore Server state.", "submenu", "server.system.backup"),
        ("server_sys_updates", "Updates", "Check or apply Data Relay Link and Relay Engine updates.", "submenu", "server.system.updates"),
        ("server_sys_diag", "Diagnostics", "Run health checks or collect a support bundle.", "submenu", "server.system.diagnostics"),
        ("server_sys_audit", "Audit Log", "Review recorded administrative and policy events.", "command", "system audit"),
        ("server_sys_export", "Configuration", "Test, diff, apply and export ConfigurationBundle", "submenu", "server.system.configuration"),
        ("server_sys_version", "Version Information", "Show installed product and Relay Engine versions.", "command", "system version"),
        ("server_sys_uninstall", "Uninstall Data Relay Link", "Remove the Server installation from this host.", "command", "system uninstall"),
        ("server_sys_revisions", "Revisions / Rollback", "Inspect configuration history, compare revisions or request rollback.", "submenu", "server.system.revisions"),
        ("server_sys_certificates", "Certificates", "Check certificate status and prerequisites, or manage certificates.", "submenu", "server.system.certificates"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.configuration": (
        ("server_cfg_test", "Test Configuration", "Validate a ConfigurationBundle without applying it.", "command", "test configuration"),
        ("server_cfg_diff", "Diff Configuration", "Compare a bundle with the current Server configuration.", "command", "system diff configuration"),
        ("server_cfg_apply", "Apply Configuration", "Review and apply a validated ConfigurationBundle.", "command", "system apply configuration"),
        ("server_cfg_export", "Export Configuration", "Export the current configuration as a ConfigurationBundle.", "command", "system export configuration"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.revisions": (
        ("revisions_list", "List Revisions", "List saved configuration revisions and their identifiers.", "command", "system revisions"),
        ("revision_show", "Show Revision", "Inspect the saved configuration for one revision.", "command", "system revision"),
        ("revision_diff", "Compare Revisions", "Compare two saved revisions without applying either one.", "workflow", "diff_revisions"),
        ("revision_rollback", "Rollback to Revision", "Confirmation required", "command", "system rollback"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.certificates": (
        ("certificate_status", "Certificate Status", "Show the configured certificate and its validity.", "command", "system certificate status"),
        ("certificate_preflight", "Check Prerequisites", "Check DNS, port and configuration prerequisites before issuance.", "command", "system certificate preflight"),
        ("certificate_issue", "Issue Certificate", "Request and install a certificate for the configured hostname.", "command", "system certificate issue"),
        ("certificate_import", "Import Certificate", "Install a certificate and matching private key from local files.", "workflow", "import_mcp_certificate"),
        ("certificate_renew", "Renew Certificate", "Renew the certificate for the configured hostname.", "command", "system certificate renew"),
        ("remote_certificate_status", "Remote Service Certificate Status", "Show the certificates of names published by hostname.", "command", "system certificate remote-service status"),
        ("wildcard_status", "Automatic Wildcard Certificate Status", "Show the certificate for all published names and its renewal.", "command", "system certificate remote-service wildcard status"),
        ("wildcard_set", "Set Up Automatic Wildcard Certificate", "Enter a Cloudflare API token once; the certificate is obtained and renewed automatically.", "command", "system certificate remote-service wildcard set cloudflare"),
        ("wildcard_check", "Check DNS Provider Access", "Test the stored API token with one temporary DNS record.", "command", "system certificate remote-service wildcard check"),
        ("wildcard_renew", "Renew Wildcard Certificate Now", "Request a new wildcard certificate at once. Existing connections stay.", "command", "system certificate remote-service wildcard renew"),
        ("wildcard_remove", "Remove DNS Provider", "Remove the API token; the certificate stays until it expires; confirmation required.", "command", "system certificate remote-service wildcard remove"),
        ("remote_certificate_issue", "Issue Remote Service Certificate", "Request a certificate for one published hostname by HTTP-01 on TCP/80.", "workflow", "issue_remote_service_certificate"),
        ("remote_certificate_renew", "Renew Remote Service Certificate", "Renew the certificate of one hostname now. Existing connections stay.", "workflow", "renew_remote_service_certificate"),
        ("remote_certificate_import", "Import Remote Service Certificate", "Validate a certificate and key and serve them. Existing connections stay.", "workflow", "import_remote_service_certificate"),
        ("remote_certificate_rollback", "Rollback Remote Service Certificate", "Serve the previous certificate of a scope again.", "workflow", "rollback_remote_service_certificate"),
        ("remote_certificate_revoke", "Withdraw Remote Service Certificate", "Stop serving a certificate and remove its key here; confirmation required.", "workflow", "revoke_remote_service_certificate"),
        ("remote_origin_trust_import", "Import Remote Service Origin Trust", "Store the CA that verifies an HTTPS target.", "workflow", "import_remote_service_origin_trust"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.settings": (
        ("server_show_settings", "Show current Server settings", "Inspect configured endpoints, hostnames and port range.", "command", "system status"),
        ("server_set_public", "Remote Service public hostname", "Set the public FQDN used by Remote Service endpoints.", "workflow", "set_public_hostname"),
        ("server_set_bootstrap", "Bootstrap hostname", "Set the hostname used by the Zero-Touch bootstrap endpoint.", "workflow", "set_bootstrap_hostname"),
        ("server_set_publication_domain", "Publication domain", "Configure the suffix of automatic hostnames.", "workflow", "set_publication_domain"),
        ("server_enable_web_publishing", "Enable web publishing", "Serve FQDN Remote Services on TCP/80 and TCP/443; keeps existing endpoints.", "command", "set server web-publishing enabled"),
        ("server_disable_web_publishing", "Disable web publishing", "Ends connections of names published by hostname; settings are kept.", "command", "set server web-publishing disabled"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.backup": (
        ("server_bak_create", "Create backup", "Create a consistent backup of Server configuration and state.", "command", "system backup"),
        ("server_bak_restore", "Restore backup", "First validate read-only: system backup validate <PATH>", "workflow", "restore_backup"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.updates": (
        ("server_upd_product", "Update Data Relay Link", "Download and install a verified Data Relay Link update.", "command", "system update product"),
        ("server_upd_upstream", "Check upstream relay-engine release", "Check the available upstream Relay Engine release without installing it.", "command", "system update check-engine"),
        ("server_upd_engine", "Update Relay Engine (FRP)", "Download and install a verified Relay Engine update.", "command", "system update engine"),
        ("back", "Back", "", "back", None),
    ),
    "server.system.diagnostics": (
        ("server_diag_doctor", "Run health checks", "Check Server configuration, dependencies and service health.", "command", "system diagnostics"),
        ("server_diag_support", "Create support bundle", "Collect Server diagnostics and logs for support.", "command", "system support-bundle"),
        ("back", "Back", "", "back", None),
    ),
}

def _nav_key_for_role(role):
    client, server = role_parts(role)
    if client:
        return "client"
    if server:
        return "server"
    return ""


def navigation_entries(menu_key):
    """Return navigation rows for a menu key."""
    return list(NAVIGATION_TREE.get(menu_key, ()))


def render_navigation_menu(menu_key, title=None):
    """Render one navigation level without backend command hints."""
    entries = navigation_entries(menu_key)
    lines = []
    if title:
        lines.append(title)
        lines.append("=" * len(title))
        lines.append("")
    n = 0
    for _action_id, label, description, _kind, _target in entries:
        n += 1
        lines.append("%s) %s" % (n, label))
        if description:
            lines.append("   %s" % description)
    if entries:
        lines.append("")
        lines.append(navigation_footer(menu_key))
    return "\n".join(lines) + ("\n" if lines else "")


def navigation_resolve(menu_key, choice):
    """Resolve a numeric choice to (action_id, label, description, kind, target)."""
    text = str(choice or "").strip()
    if not text.isdigit():
        return None
    n = int(text)
    entries = navigation_entries(menu_key)
    if n < 1 or n > len(entries):
        return None
    return entries[n - 1]


# --- U-013: consistent navigation semantics -----------------------------------
#   ?  context help for the current menu (stay in the menu)
#   0  previous menu (submenus); not available at a top-level menu
NAV_ROOT_KEYS = frozenset({"client", "server"})


def navigation_is_root(menu_key):
    return menu_key in NAV_ROOT_KEYS


def navigation_exit_number(menu_key):
    for n, row in enumerate(navigation_entries(menu_key), 1):
        if row[3] == "exit":
            return n
    return None


def navigation_back_entry(menu_key):
    for row in navigation_entries(menu_key):
        if row[3] == "back":
            return row
    return None


def navigation_footer(menu_key):
    if navigation_is_root(menu_key):
        return "? Help"
    return "? Help   0 Back"


def navigation_title(menu_key):
    tail = str(menu_key).split(".")[-1].replace("_", " ")
    return tail.title() if tail else str(menu_key)


def _nav_looks_like_command(raw):
    text = str(raw or "").strip().lower()
    if not text:
        return False
    first = text.split()[0]
    return first in {
        "show", "set", "unset", "test", "system", "create", "help", "menu",
        "exit", "quit",
    }


def navigation_classify(menu_key, choice):
    """Classify one menu input.

    Returns (kind, entry): kind is one of
      help    -- `?`; entry None; caller shows navigation_help and stays
      back    -- `0` in a submenu; entry is the menu's Back row (or None)
      top     -- `0` at a top-level menu; there is no previous menu; stay
      select  -- a valid number; entry is the navigation row
      invalid -- anything else; stay
    """
    if not navigation_entries(menu_key):
        return ("invalid", None)
    text = str(choice or "").strip()
    if text == "?":
        return ("help", None)
    if text == "0":
        if navigation_is_root(menu_key):
            return ("top", None)
        return ("back", navigation_back_entry(menu_key))
    if text.isascii() and text.isdigit():
        entry = navigation_resolve(menu_key, text)
        if entry:
            return ("select", entry)
    return ("invalid", None)


def navigation_help(menu_key):
    """Context help for one menu level (what the keys do here)."""
    entries = navigation_entries(menu_key)
    title = "Menu help \u2014 %s" % navigation_title(menu_key)
    lines = [title, "-" * len(title), ""]
    lines.append("Type a number and press Enter to choose an item.")
    lines.append("  ?   Show this help. You stay in this menu.")
    exit_n = navigation_exit_number(menu_key)
    if navigation_is_root(menu_key):
        if exit_n:
            lines.append(
                "  %d   Exit. 0 is not used here because this is the top menu."
                % exit_n
            )
    else:
        lines.append("  0   Go back to the previous menu.")
    lines.append("")
    lines.append("Items:")
    n = 0
    for _aid, label, description, _kind, _target in entries:
        n += 1
        if description:
            lines.append("  %d) %s - %s" % (n, label, description))
        else:
            lines.append("  %d) %s" % (n, label))
    lines.append("")
    lines.append(
        "To run a command directly, leave the menu and type it at the "
        "drlink> prompt."
    )
    return "\n".join(lines) + "\n"


def navigation_top_message(menu_key):
    exit_n = navigation_exit_number(menu_key)
    tail = "Enter %d to exit" % exit_n if exit_n else "Use Exit to leave"
    return "0 is not available here: this is the top menu. %s, or ? for help." % tail


def navigation_invalid_message(menu_key, raw=""):
    """Context-aware guidance for an invalid menu input."""
    entries = navigation_entries(menu_key)
    count = len(entries)
    exit_n = navigation_exit_number(menu_key)
    root = navigation_is_root(menu_key)
    if _nav_looks_like_command(raw):
        if root:
            leave = (
                "Choose %d (Exit) to leave this menu, then run the command at "
                "the drlink> prompt." % exit_n
                if exit_n
                else "Leave this menu, then run the command at the drlink> prompt."
            )
        else:
            leave = (
                "Enter 0 to go back to the previous menu, then choose Exit at "
                "the top menu and run the command at the drlink> prompt."
            )
        return (
            "ERROR:\n"
            "This prompt is waiting for a menu selection (1-%d).\n\n"
            "The entered text looks like a DRLink command.\n\n"
            "%s\n\n"
            "No changes were applied." % (count, leave)
        )
    if root:
        extra = " (%d = Exit)" % exit_n if exit_n else ""
        return "ERROR: select 1-%d%s. Enter ? for help." % (count, extra)
    return (
        "ERROR: select 1-%d. Enter ? for help, or 0 to go back to the "
        "previous menu." % count
    )


# Backwards-compatible guided-menu helpers (flat listing of root domains).
GUIDED_MENU = NAVIGATION_TREE


def _guided_menu_key(role):
    return _nav_key_for_role(role)


def _guided_menu_sections(role):
    key = _guided_menu_key(role)
    entries = navigation_entries(key)
    yield None, tuple((a, label, desc) for a, label, desc, _k, _t in entries)


def guided_menu_entries(role):
    """Ordered guided-menu rows for role: list of (n, action_id, label, hint)."""
    rows = []
    n = 0
    for _category, entries in _guided_menu_sections(role):
        for action_id, label, hint in entries:
            n += 1
            rows.append((n, action_id, label, hint))
    return rows


def render_guided_menu(role):
    """Text block for the numbered guided menu (root domains only)."""
    key = _guided_menu_key(role)
    if not key:
        return ""
    title = "Data Relay Link — " + (
        "Agent Host" if key == "client" else "DRLink Server"
    )
    return render_navigation_menu(key, title=title)


def guided_menu_action(role, choice):
    """Resolve a numeric root-menu choice to action_id, or None."""
    resolved = navigation_resolve(_guided_menu_key(role), choice)
    if not resolved:
        return None
    return resolved[0]


# Resource-domain grouping for large Tab / context candidate lists.
COMPLETION_DOMAIN_GROUPS = (
    (
        "Managed Hosts",
        (
            "managed-hosts",
            "managed-services",
            "managed-host",
            "clients",
            "client",
            "managed-host-groups",
            "managed-host-group",
            "client-groups",
            "client-group",
            "enrollments",
            "enrollment",
        ),
    ),
    (
        "Remote Services",
        (
            "remote-services",
            "remote-service",
            "services",
            "service",
            "service-profiles",
            "service-profile",
        ),
    ),
    (
        "Network Objects",
        (
            "network-objects",
            "network-object",
            "network-groups",
            "network-group",
            "objects",
            "object",
            "object-groups",
            "object-group",
        ),
    ),
    (
        "Service Objects",
        (
            "service-objects",
            "service-object",
            "service-groups",
            "service-group",
        ),
    ),
    (
        "Access Control",
        (
            "acls",
            "acl",
            "access-log",
            # Hidden compatibility tokens (must not create "Other").
            "access-rules",
            "access-rule",
            "access-source",
            "service-access",
            "access-service",
            "access-lists",
            "access-list",
        ),
    ),
    (
        "Remote Access",
        (
            "remote-access",
            "published-services",
            "published-service",
            "service-presets",
            "service-preset",
            "managed-endpoints",
            "managed-endpoint",
        ),
    ),
    (
        "Internet Access",
        (
            "internet-access",
            "internet",
            "internet-profiles",
            "internet-profile",
            "internet-templates",
            "internet-template",
            "fixed-tcp",
            # Hidden compatibility tokens.
            "internet-source",
            "internet-destination",
            "egress-destination",
            "egress-source",
        ),
    ),
    (
        "AI Access",
        (
            "ai-access",
            "ai-identities",
            "mcp-server",
            "ai-identity",
            "ai-principals",
            "ai-principal",
            "ai-activity",
            "ai-access-log",
            "permission-objects",
            "permission-object",
            "permission-groups",
            "permission-group",
        ),
    ),
    (
        "System",
        (
            "status",
            "version",
            "server-status",
            "upstream",
            "audit",
            "backup",
            "support-bundle",
            "info",
            "server",
            "product",
            "engine",
        ),
    ),
)


def group_completion_candidates(candidates):
    """Group resource tokens by product domain for large Tab/context lists."""
    items = [str(c) for c in (candidates or []) if str(c).strip()]
    if len(items) < 6:
        return None
    assigned = set()
    groups = []
    for title, members in COMPLETION_DOMAIN_GROUPS:
        hit = [c for c in items if c in members]
        if hit:
            groups.append((title, hit))
            assigned.update(hit)
    other = [c for c in items if c not in assigned]
    # Never advertise an "Other" bucket in normal product discovery.
    if other:
        # Attach leftovers to System rather than inventing a catch-all label.
        for i, (title, members) in enumerate(groups):
            if title == "System":
                groups[i] = (title, list(members) + other)
                other = []
                break
        if other:
            groups.append(("System", other))
    if len(groups) <= 1:
        return None
    return groups

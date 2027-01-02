#!/usr/bin/env python3
"""``show … --json``: what a read-only command knows, for a program instead of a person.

One envelope for every command (docs/CLI_REFERENCE.md, "Automation"). Lists and
objects come from the same functions as the tables. Status screens are given as
their labelled fields. Nothing here changes anything.
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "drlink.cli/v1"


class NotFound(Exception):
    pass


class ScreenFailed(Exception):
    pass


def _v24():
    import drlink_v24

    return drlink_v24


def _cli():
    import drlink_v24_cli

    return drlink_v24_cli


def _found(row, what, name):
    if not row:
        raise NotFound("%s '%s' was not found." % (what, name))
    return row


def _key(label):
    return re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")


def _screen(plane, tokens):
    """A screen of "Label : value" lines as an object; what is no such line goes to ``notes``."""
    import drlink_control_cli

    text, problem = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(text), contextlib.redirect_stderr(problem):
        code = drlink_control_cli.dispatch(tokens, plane=plane)
    if code:
        raise ScreenFailed(problem.getvalue().strip() or text.getvalue().strip() or "The command failed.")
    data, notes = {}, []
    for line in text.getvalue().splitlines():
        match = re.match(r"^\s*([A-Z][^:]{0,40}?)\s*:\s+(\S.*)$", line)
        if match and _key(match.group(1)) not in data:
            data[_key(match.group(1))] = match.group(2).strip()
        elif line.strip() and not re.fullmatch(r"\s*[=-]{3,}\s*", line):
            notes.append(line.strip())
    if notes:
        data["notes"] = notes
    return data


# ---- objects ---------------------------------------------------------------

def _network_object(plane, view):
    kind = "managed-host" if view["type"] == "managed_endpoint" or view["origin"] == "managed" else view["type"]
    return {"name": view["name"], "type": kind, "values": view["values"], "status": view["status"],
            "description": view["description"] or ""}


def network_objects(plane):
    names = {row["name"] for row in _v24().list_network_objects(plane)}
    return [_network_object(plane, view) for view in plane.list_objects() if view["name"] in names]


def network_object(plane, name, references=None):
    if references not in (None, "references"):
        raise TypeError("unexpected positional argument")
    view = plane._object_view(_found(plane.get_object(name), "Network Object", name))
    return _references(plane.object_references(name)) if references else _network_object(plane, view)


def _references(rows):
    return [row["display"] for row in rows]


def _members(plane, table, member, target, identifier):
    return [row["name"] for row in plane.conn.execute(
        "SELECT o.name FROM %s x JOIN %s o ON o.id = x.%s WHERE x.group_id = ? ORDER BY o.name" % (table, target, member),
        (identifier,))]


def _names(plane, table):
    return [row["name"] for row in plane.conn.execute("SELECT name FROM %s ORDER BY name" % table)]


def network_group(plane, name, references=None):
    if references not in (None, "references"):
        raise TypeError("unexpected positional argument")
    row = _found(plane.get_object_group(name), "Network Group", name)
    if references:
        return _references(_v24().network_group_references(plane, name))
    return {"name": row["name"], "members": sorted(m["name"] for m in plane._expand_group_members(row["id"], set()))}


def service_object(plane, name, references=None):
    if references not in (None, "references"):
        raise TypeError("unexpected positional argument")
    row = _found(_v24().get_service_object(plane, name), "Service Object", name)
    if references:
        return _references(_v24().service_object_references(plane, name))
    return {key: row[key] for key in ("name", "type", "port", "application")}


def service_group(plane, name, references=None):
    if references not in (None, "references"):
        raise TypeError("unexpected positional argument")
    row = _found(_v24().get_service_group(plane, name), "Service Group", name)
    if references:
        return _references(_v24().service_group_references(plane, name))
    return {"name": row["name"], "members": _members(plane, "service_group_members", "service_object_id", "service_objects", row["id"])}


def permission_object(plane, name):
    row = _found(_v24().get_permission_object(plane, name), "Permission Object", name)
    return {"name": row["name"], "permissions": [r["permission"] for r in plane.conn.execute(
        "SELECT permission FROM permission_object_members WHERE permission_object_id = ? ORDER BY permission", (row["id"],))]}


def permission_group(plane, name):
    row = _found(_v24().get_permission_group(plane, name), "Permission Group", name)
    return {"name": row["name"], "members": _members(plane, "permission_group_members", "permission_object_id", "permission_objects", row["id"])}


def _each(names, one):
    return lambda plane: [one(plane, name) for name in names(plane)]


# ---- hosts and services ----------------------------------------------------

def _host(plane, row):
    from drlink_control_plane import last_contact

    return {"id": row["id"], "name": row["label"] or row["hostname"] or row["id"][:8], "hostname": row["hostname"] or None,
            "status": plane.managed_host_connectivity(row), "last_seen": last_contact(row)}


def managed_hosts(plane):
    return [_host(plane, row) for row in plane.conn.execute("SELECT * FROM clients ORDER BY COALESCE(label, hostname, id)")]


def managed_services(plane, client_id=None):
    import drlink_web_publication as web

    cli = _cli()
    states, outside, host, found, clients = web.status(plane), web.external(plane), cli.published_host(plane), [], {}
    for row in plane.conn.execute(cli._SERVICE_ROWS + "ORDER BY s.name, s.id").fetchall():
        owner = row["client_id"]
        if client_id not in (None, owner):
            continue
        if owner not in clients:
            clients[owner] = plane.conn.execute("SELECT * FROM clients WHERE id=?", (owner,)).fetchone()
        endpoint, status = cli.service_view(plane, clients[owner], row, states, outside, host)
        found.append({"name": row["name"], "managed_host": row["host_label"] or row["host_name"] or owner[:8],
                      "managed_host_id": owner, "endpoint": endpoint, "public_port": row["public_port"],
                      "public_hostname": row["public_hostname"] or None, "destination": row["destination_name"] or None,
                      "target_host": row["target_host"], "target_port": row["target_port"],
                      "service": row["object_name"] or None, "enabled": bool(row["enabled"]), "status": status})
    return found


def service_moves(plane, client_id):
    import drlink_web_publication as web

    states, outside, found = web.status(plane), web.external(plane), []
    for sid, record in web.moving(plane).items():
        row = plane.conn.execute("SELECT name, public_port, client_id FROM published_services WHERE id=?", (sid,)).fetchone()
        if row is None or row["client_id"] != client_id:
            continue
        status, detail = states.get(sid, ("PENDING_INGRESS", ""))
        seen = outside.get(record["hostname"]) or {}
        found.append({"name": row["name"], "public_port": row["public_port"], "public_hostname": record["hostname"],
                      "state": record["state"], "status": status, "detail": detail or None,
                      "outside": seen.get("state"), "advice": seen.get("advice") or None})
    return found


def managed_host(plane, selector, view="overview", *more):
    row = _found(plane.get_client(selector), "Managed Host", selector)
    if view == "remote-services" and not more:
        return managed_services(plane, row["id"])
    if view == "remote-services" and more == ("moves",):
        return service_moves(plane, row["id"])
    if view == "addresses":
        endpoint = plane.conn.execute("SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id = o.id "
                                      "WHERE e.client_id = ?", (row["id"],)).fetchone()
        return plane.endpoint_addresses(endpoint["name"]) if endpoint else []
    if view not in ("overview", "agent"):
        raise NotFound("Managed Host view '%s' has no JSON output." % " ".join((view,) + more))
    return {**_host(plane, row), "ai_executor": plane.ai_executor_status(row)}


def _tool(name):
    from drlink_control_cli import _server_dr_tool_path

    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(_server_dr_tool_path(name)))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def managed_host_groups(plane, selector=None):
    tool = _tool("frp-groups")
    state, registry = tool.load_state(), tool.CREG

    def group(identifier, entry):
        return {"id": identifier, "name": entry.get("name") or identifier, "description": entry.get("description") or "",
                "members": [{"id": mid, "name": c.get("label") or c.get("hostname") or mid}
                            for mid, c in registry.clients_in_group(state, identifier)]}
    if selector is not None:
        try:
            return group(*registry.resolve_group(state, selector))
        except registry.GroupLookupError as exc:
            raise NotFound(str(exc)) from exc
    return [group(*item) for item in registry.sorted_groups(state)]


def enrollments(plane, identifier=None):
    tool = _tool("frp-enrollments")
    config = json.loads(tool.CONFIG.read_text(encoding="utf-8"))
    first = config["enrollments_dir"]
    rows = tool.collect_rows(tool.remap(first), tool.remap(config.get("bootstrap_dir") or str(Path(first).parent / "bootstrap")),
                             int(time.time()))
    rows = [{key: None if row[key] == "-" else row[key] for key in ("id", "type", "label", "created", "expires", "state")}
            for row in rows]
    if identifier is None:
        return rows
    return _found(next((row for row in rows if row["id"] == identifier.lower()), None), "Enrollment", identifier)


def _agent_services(plane):
    cli = _cli()
    rows = plane.conn.execute("SELECT * FROM agent_remote_services WHERE delete_pending = 0 ORDER BY name").fetchall()
    return [{"name": row["name"], "destination": row["destination"], "service": row["service_object"], "endpoint": endpoint,
             "public_hostname": (row["public_hostname"] if "public_hostname" in row.keys() else None) or None,
             "enabled": bool(row["enabled"]), "status": status, "reason": row["reason"] or None}
            for row, endpoint, status in cli.agent_service_views(plane, rows, cli._CatalogRead(plane))]


def _agent_service(plane, name):
    return _found(next((row for row in _agent_services(plane) if row["name"].casefold() == name.casefold()), None),
                  "Remote Service", name)


# ---- rules and identities --------------------------------------------------

def _policy(family):
    def show(plane, name=None, *_impact):
        if _impact:
            raise TypeError("unexpected positional argument")
        policy = _v24().get_access_policy(plane, family)
        rules = _ai_rules(plane) if family == "ai" else [
            {**{key: rule[key] for key in ("name", "sources", "destinations", "services", "enabled", "expires_at")},
             "description": rule["description"] or "", "service": _v24()._rule_service_public_name(plane, rule["id"]) or None}
            for rule in plane.list_rules(family)]
        if name is not None:
            return _found(next((rule for rule in rules if rule["name"].casefold() == name.casefold()), None), "Rule", name)
        return {"mode": policy["mode"], "enforcement": policy["enforcement"], "rules": rules,
                "access": "stopped" if policy["enforcement"] == "disabled" else "on"}
    return show


def _ai_rules(plane):
    v24, found = _v24(), []
    for row in plane.conn.execute("SELECT * FROM ai_policy_rules ORDER BY name").fetchall():
        principal = plane.conn.execute("SELECT name FROM ai_principals WHERE id = ?", (row["source_identity_id"],)).fetchone()
        destination, permission = _cli()._ai_rule_labels(plane, row)
        found.append({"name": row["name"], "source": principal["name"] if principal else None, "destination": destination,
                      "permission": permission, "paths": list(v24.list_ai_policy_path_scopes(plane, row["name"])),
                      "enabled": bool(row["enabled"]), "expires_at": row["expires_at"] or None,
                      "job_timeout_seconds": row["job_timeout_seconds"], "execution": v24.ai_rule_execution(row) or None})
    return found


def ai_identity(plane, name):
    row = _found(plane.get_principal(name), "AI Identity", name)
    return {"name": row["name"], "status": _cli().credential_word(row), "enabled": bool(row["enabled"]),
            "rules": [rule["name"] for rule in _ai_rules(plane) if rule["source"] == row["name"]]}


def ai_access_log(plane, *filters):
    v24, wanted = _v24(), dict(zip(filters[::2], filters[1::2]))
    found = []
    permission = wanted.get("permission")
    for row in plane.list_ai_activity(principal=wanted.get("identity"), endpoint=wanted.get("destination"),
                                      capabilities=v24.capabilities_of(permission) if permission else None):
        capability = str(row.get("capability") or row.get("action") or "")
        permission = v24.CAP_TO_PERMISSION.get(capability, capability)
        found.append({"time": row.get("timestamp"), "identity": row.get("principal_name"), "destination": row.get("endpoint_name"),
                      "permission": permission, "operation": capability, "result": row.get("result") or row.get("decision"),
                      "execution_state": row.get("execution_state"), "exit_code": row.get("exit_code"),
                      "rule": row.get("matched_rule")})
    return found


def revisions(plane):
    from drlink_control_cli import _public_revision_command

    return [{"revision": row["revision"], "created_at": row["created_at"], "command": _public_revision_command(row["command"])}
            for row in plane.list_revisions()]


def mcp_certificate(plane):
    import drlink_mcp_tls

    return drlink_mcp_tls.status_view(plane, plane.root)


def remote_service_certificates(plane):
    import drlink_mcp_tls

    return drlink_mcp_tls.remote_service_certificate_status(plane.root)


def version(plane):
    path = Path(plane.root or "/") / "etc/drlink/version"
    pairs = (line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line) if path.is_file() else ()
    return {_key(key): value.strip() for key, value in pairs}


def proxy(plane):
    from drlink_agent_proxy import load_proxy

    saved = load_proxy(plane.root)
    return {"configured": saved is not None, "host": saved.host if saved else None, "port": saved.port if saved else None}


def _words(*tokens):
    return lambda plane, *more: _screen(plane, list(tokens + more))


BUILDERS = {
    ("show", "status"): _words("show", "status"),
    ("show", "agent"): _words("show", "agent"),
    ("show", "network-objects"): network_objects,
    ("show", "network-object"): network_object,
    ("show", "network-groups"): _each(lambda plane: _names(plane, "object_groups"), network_group),
    ("show", "network-group"): network_group,
    ("show", "service-objects"): _each(lambda plane: _names(plane, "service_objects"), service_object),
    ("show", "service-object"): service_object,
    ("show", "service-groups"): _each(lambda plane: _names(plane, "service_groups"), service_group),
    ("show", "service-group"): service_group,
    ("show", "permission-objects"): _each(lambda plane: _names(plane, "permission_objects"), permission_object),
    ("show", "permission-object"): permission_object,
    ("show", "permission-groups"): _each(lambda plane: _names(plane, "permission_groups"), permission_group),
    ("show", "permission-group"): permission_group,
    ("show", "managed-host-groups"): managed_host_groups,
    ("show", "managed-host-group"): managed_host_groups,
    ("show", "managed-services"): managed_services,
    ("show", "managed-hosts"): managed_hosts,
    ("show", "managed-host"): managed_host,
    ("show", "enrollments"): enrollments,
    ("show", "enrollment"): enrollments,
    ("show", "remote-access"): _policy("remote"),
    ("show", "internet-access"): _policy("internet"),
    ("show", "ai-access"): _policy("ai"),
    ("show", "ai-identities"): _each(lambda plane: _names(plane, "ai_principals"), ai_identity),
    ("show", "ai-identity"): ai_identity,
    ("show", "ai-access-log"): ai_access_log,
    ("show", "remote-services"): _agent_services,
    ("show", "remote-service"): _agent_service,
    ("show", "proxy"): proxy,
    ("system", "version"): version,
    ("system", "revisions"): revisions,
    ("system", "certificate", "status"): mcp_certificate,
    ("system", "certificate", "remote-service", "status"): remote_service_certificates,
}


def builder(tokens):
    """(path, function) for the longest known command at the start of ``tokens``."""
    for length in range(min(len(tokens), 4), 1, -1):
        path = tuple(tokens[:length])
        if path in BUILDERS:
            return path, BUILDERS[path]
    return None, None


_ROLES = {"client": "agent", "partial_client": "agent", "partial_server": "server"}


def envelope(tokens, role, code, data=None, error=None):
    return {"schema": SCHEMA, "command": " ".join(tokens), "role": _ROLES.get(role, role), "ok": error is None,
            "exit_code": code, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "data": data, "error": error}


def failure(kind, message):
    return {"code": kind, "message": str(message).strip()}


def answer(tokens, role, root):
    """The envelope for a command that the grammar accepted."""
    path, build = builder(tokens)
    if build is None:
        return envelope(tokens, role, 2, error=failure("NO_JSON", "This command has no JSON output."))
    from drlink_control_plane import ControlPlane, ControlPlaneError

    try:
        data = build(ControlPlane(root or None, read_only=True), *tokens[len(path):])
    except NotFound as exc:
        return envelope(tokens, role, 1, error=failure("NOT_FOUND", exc))
    except TypeError as exc:
        if "positional argument" not in str(exc):
            return envelope(tokens, role, 1, error=failure("FAILED", "%s: %s" % (type(exc).__name__, exc)))
        return envelope(tokens, role, 2, error=failure("USAGE", "Unexpected or missing arguments."))
    except (ControlPlaneError, SystemExit, ScreenFailed) as exc:
        return envelope(tokens, role, 1, error=failure("FAILED", exc))
    except Exception as exc:  # noqa: BLE001 - a program reads this output; it gets an answer in the promised form
        return envelope(tokens, role, 1, error=failure("FAILED", "%s: %s" % (type(exc).__name__, exc)))
    return envelope(tokens, role, 0, data=data)

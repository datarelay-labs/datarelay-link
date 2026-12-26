#!/usr/bin/env python3
"""What the Control DB says is published on the web, and for whom.

Every process that needs this reads it here: the authority process turns it
into the relay's views, the management API into an Agent's connection list, and
the CLI into status. Nothing in this module changes anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

BASE = Path("var/lib/drlink/web")
CONTROL_PORT = 64999
# Private to one Agent's loopback address, so every Agent has all of them.
SERVICE_PORTS = range(65000, 65536)
MIGRATION_KEY = "web_move:"
_INTENT = {"application", "public_scheme", "tls_mode", "hostname_intent", "desired_enabled"}


def lane_id(client_id: str) -> str:
    return hashlib.sha256(("drlink-web-lane:%s" % client_id).encode()).hexdigest()[:16]


def views_dir(root=None) -> Path:
    return Path(root or "/") / BASE / "views"


def server_epoch(plane) -> str:
    row = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    if not row or not row[0]:
        raise ValueError("Server epoch is unavailable")
    return str(row[0])


def _intent(text):
    from frp_hostname import WEB_ORIGIN_FIELDS, normalize_web_origin_fields

    intent = json.loads(text) if isinstance(text, str) else text
    if (not isinstance(intent, dict) or not _INTENT <= set(intent)
            or set(intent) - _INTENT - set(WEB_ORIGIN_FIELDS) or type(intent["desired_enabled"]) is not bool):
        raise ValueError("publication settings are invalid")
    app, scheme, mode = intent["application"], intent["public_scheme"], intent["tls_mode"]
    if (app not in ("http", "https")
            or (scheme, mode) not in (("http", None), ("https", "server"), ("https", "passthrough"))
            or mode == "passthrough" and app != "https"):
        raise ValueError("publication protocol settings are invalid")
    origin = {k: intent[k] for k in WEB_ORIGIN_FIELDS if k in intent}
    if normalize_web_origin_fields(origin, application=app, tls_mode=mode) != origin:
        raise ValueError("origin settings are invalid")
    return intent


def moving(plane) -> dict:
    """Port services that are also published by name until the operator finishes or cancels the move."""
    found = {}
    for row in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?", (MIGRATION_KEY + "*",)):
        record = json.loads(row["value"])
        if not isinstance(record, dict) or record.get("state") not in ("BOTH", "FINISHING"):
            raise ValueError("a stored move from Port to hostname is invalid")
        found[row["key"][len(MIGRATION_KEY):]] = record
    return found


def assert_not_moving(plane, *, owner_id=None, publication_id=None, name=None):
    """The Port of a service being moved stays until the move is finished."""
    from drlink_control_db import ControlPlaneError

    for sid, record in moving(plane).items():
        if record["state"] == "FINISHING":
            continue
        row = plane.conn.execute("SELECT client_id,name FROM published_services WHERE id=? AND released=0", (sid,)).fetchone()
        if (row is not None and (publication_id is None or publication_id == sid)
                and (owner_id is None or owner_id == row["client_id"])
                and (name is None or str(name).casefold() == row["name"].casefold())):
            raise ControlPlaneError("Remote Service %s is being moved from its Port to %s. Finish or cancel the move first."
                                    % (row["name"], record["hostname"]))


def start_move(plane, client_id, name, *, hostname="auto", origin=None) -> dict:
    """Publish a Port service by name as well. Both work until the move is finished."""
    import drlink_web_names as web_names
    from drlink_control_db import ControlPlaneError
    from frp_hostname import normalize_web_origin_fields
    from frp_server_config import load_config

    result = {}
    config = load_config(Path(plane.root or "/") / "etc/drlink/config.json")
    found = plane.conn.execute("SELECT id FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE AND released=0",
                               (client_id, name)).fetchone()
    own = found["id"] if found else None
    try:
        reviewed = web_names.review(plane, client_id, name, hostname, config=config, existing=own)
    except ValueError as exc:
        raise ControlPlaneError(str(exc)) from exc

    def write():
        row = plane.conn.execute(
            "SELECT p.*, o.type AS object_type, o.application FROM published_services p "
            "LEFT JOIN remote_service_meta m ON m.service_id=p.id LEFT JOIN service_objects o ON o.id=m.service_object_id "
            "WHERE p.client_id=? AND p.name=? COLLATE NOCASE AND p.released=0 AND p.publication_mode='port'",
            (client_id, name)).fetchone()
        if row is None or row["public_port"] is None or not row["enabled"]:
            raise ControlPlaneError("Only an enabled Remote Service with a Port can be moved to a hostname")
        if row["id"] in moving(plane):
            raise ControlPlaneError("Remote Service %s is already being moved" % row["name"])
        if row["object_type"] != "tcp" or row["application"] not in ("http", "https"):
            raise ControlPlaneError("Only a Service Object declared as http or https can be published by hostname")
        try:
            assigned, chosen = web_names.choose(
                plane, client_id, row["name"], hostname=hostname, config=config, existing=own, reviewed=reviewed)
            fields = normalize_web_origin_fields(origin or {}, application=row["application"], tls_mode="server")
        except ValueError as exc:
            raise ControlPlaneError(str(exc)) from exc
        record = {"state": "BOTH", "hostname": assigned, "since": int(time.time()), "intent": {
            "application": row["application"], "public_scheme": "https", "tls_mode": "server",
            "hostname_intent": chosen, "desired_enabled": True, **fields}}
        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
                           (MIGRATION_KEY + row["id"], json.dumps(record, sort_keys=True)))
        result.update(record, id=row["id"], name=row["name"], port=row["public_port"], dns=reviewed.verdict(assigned),
                      advice=web_names.advice(reviewed.verdict(assigned), config))
        return {"entity": {"type": "published-service", "id": row["id"], "name": row["name"]},
                "operation": "move-start", "after": "Port %s and %s" % (row["public_port"], assigned)}

    plane._mutate("move remote-service %s to a hostname" % name, "publish a Port service by hostname as well", write)
    return result


def cancel_move(plane, client_id, name) -> dict:
    from drlink_control_db import ControlPlaneError

    result = {}

    def write():
        row = _moving_row(plane, client_id, name)
        request = _release_pending(plane, row)
        if moving(plane)[row["id"]]["state"] == "FINISHING" and request is not None:
            if request["delivered_at"] is not None:
                raise ControlPlaneError("The Agent is releasing the Port now, so the move can no longer be cancelled")
            import drlink_transitions
            drlink_transitions.transition(plane.conn, "managed_remote_service_requests", request["id"],
                                          frm="PENDING", to="FAILED", reason="CANCELLED")
        plane.conn.execute("DELETE FROM system_meta WHERE key=?", (MIGRATION_KEY + row["id"],))
        result.update(id=row["id"], name=row["name"], port=row["public_port"])
        return {"entity": {"type": "published-service", "id": row["id"], "name": row["name"]},
                "operation": "move-cancel", "after": "Port %s only" % row["public_port"]}

    plane._mutate("cancel move of remote-service %s" % name, "keep the Port, withdraw the hostname", write)
    return result


def _release_pending(plane, row):
    return plane.conn.execute("SELECT id, delivered_at FROM managed_remote_service_requests WHERE client_id=? "
                              "AND name=? COLLATE NOCASE AND status='PENDING'", (row["client_id"], row["name"])).fetchone()


def finish_move(plane, client_id, name, *, verify=None) -> dict:
    """Give up the Port. The Agent removes it; the name keeps serving throughout.

    The name is verified first, from DNS to the answer of the service. Without
    that the Port stays, because it may be the only address that works.
    """
    import drlink_web_check
    from drlink_control_db import ControlPlaneError
    from drlink_v24 import queue_managed_remote_service

    row = _moving_row(plane, client_id, name)
    record = moving(plane)[row["id"]]
    # A release that the Agent refused, or that was cancelled, is asked for again.
    if record["state"] == "BOTH" or not _release_pending(plane, row):
        seen = (verify or drlink_web_check.verify)(plane, record["hostname"], since=record.get("since", 0))
        if not drlink_web_check.current(seen):
            if seen["state"] == drlink_web_check.VERIFIED:
                seen = {**seen, "detail": "The last visit of an allowed visitor is too long ago to show that the service works now.",
                        "advice": "Open https://%s once from an address that the policy allows" % record["hostname"]}
            raise ControlPlaneError("Port %s stays, because https://%s is not verified yet.\n%s%s\n\nNo changes were applied." % (
                row["public_port"], record["hostname"], seen["detail"], "\n" + seen["advice"] if seen.get("advice") else ""))

        def write():
            if moving(plane).get(row["id"]) != record:
                raise ControlPlaneError("The move of Remote Service %s was changed while %s was verified.\n\n"
                                        "No changes were applied." % (row["name"], record["hostname"]))
            plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?", (
                json.dumps({**record, "state": "FINISHING"}, sort_keys=True), MIGRATION_KEY + row["id"]))
            return {"entity": {"type": "published-service", "id": row["id"], "name": row["name"]},
                    "operation": "move-finish", "after": "%s only" % record["hostname"]}
        with plane.batch():
            plane._mutate("finish move of remote-service %s" % name, "release the Port of a service published by hostname", write)
            queue_managed_remote_service(plane, client_id, row["name"], delete=True)
    return {"id": row["id"], "name": row["name"], "port": row["public_port"], "hostname": record["hostname"], "state": "FINISHING"}


def _moving_row(plane, client_id, name):
    from drlink_control_db import ControlPlaneError

    for sid in moving(plane):
        row = plane.conn.execute("SELECT * FROM published_services WHERE id=? AND client_id=? AND name=? COLLATE NOCASE "
                                 "AND released=0", (sid, client_id, name)).fetchone()
        if row is not None:
            return row
    raise ControlPlaneError("Remote Service %s is not being moved to a hostname" % name)


def complete_move(plane, sid) -> bool:
    """Inside the transaction that removes the Port: the same publication lives on by name."""
    from drlink_control_plane import published_service_port_to_hostname

    record = moving(plane).get(sid)
    if record is None or record["state"] != "FINISHING":
        return False
    enabled = bool(plane.conn.execute("SELECT enabled FROM published_services WHERE id=?", (sid,)).fetchone()[0])
    published_service_port_to_hostname(
        plane.conn, sid, hostname=record["hostname"], move_key=MIGRATION_KEY + sid,
        intent=json.dumps({**record["intent"], "desired_enabled": enabled}, sort_keys=True, separators=(",", ":")))
    return True


def agent_connection(root, client_id):
    """What an Agent needs to open its private web connection; None when it has none."""
    try:
        record = json.loads((Path(root or "/") / BASE / "agents" / (lane_id(client_id) + ".json")).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if record.get("owner") != client_id:
        raise ValueError("web connection record belongs to another Agent")
    return record["connection"]


def preparing(plane, client_id, connection) -> list:
    """Runtime names of an Agent that are stored, but not in ``connection`` as they are stored."""
    given = {(s["name"], s["host"], s["port"]) for s in (connection or {}).get("services", ())}
    return sorted(e["proxy_name"] for e in publications(plane) if e["owner_id"] == client_id and servable(e)
                  and (e["proxy_name"], e["target_host"], e["target_port"]) not in given)


def publishing_enabled(root) -> bool:
    try:
        return json.loads((Path(root or "/") / "etc/drlink/config.json").read_text(encoding="utf-8")).get("web_publishing") is True
    except (OSError, ValueError):
        return False


def status(plane) -> dict:
    """State of every publication for people: (state, reason). It ends at this Server; see ``external``."""
    root, result = Path(plane.root or "/"), {}
    entries = publications(plane)
    if not entries:
        return result
    enabled = publishing_enabled(root)
    problems, live, failure = {}, {}, None
    if enabled:
        try:
            problems = json.loads((root / BASE / "problems.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            problems = {}       # the authority below still says what it knows
        import drlink_web_authority
        try:
            live = drlink_web_authority.request("status", timeout=10)
            problems = {**live.get("problems", {}), **problems}
            if not live.get("serving"):
                failure = "authorization cannot be verified (%s); new connections are refused" % live.get("error")
        except (OSError, ValueError) as exc:
            failure = "the authorization service is not running (%s); new connections are refused" % exc
    for entry in entries:
        if entry["previous"]:
            continue
        lane = live.get("lanes", {}).get(lane_id(entry["owner_id"]), {})
        if entry["problem"] and entry["problem"] != "Remote Service is being deleted" and entry["enabled"]:
            state = "PENDING_INGRESS", entry["problem"]
        elif not entry["enabled"]:
            state = "DISABLED", ""
        elif not enabled:
            state = "PENDING_INGRESS", "web publishing is off; run: set server web-publishing enabled"
        elif failure:
            state = "PENDING_INGRESS", failure
        elif entry["key"] in problems:
            state = "PENDING_INGRESS", problems[entry["key"]]
        elif entry.get("scheme") == "http" and "http" in problems:
            state = "PENDING_INGRESS", problems["http"] + "; free the port or publish it with: public-scheme https"
        elif not lane.get("tunnels"):
            state = "PENDING_INGRESS", "the Agent is not connected for web services"
        else:
            state = "INGRESS_READY", "This Server is ready to serve the name."
        result[entry["id"]] = state
    return result


def external(plane) -> dict:
    """What the last check from outside found, by hostname. Only VERIFIED means that visitors can use the name."""
    try:
        found = json.loads((Path(plane.root or "/") / BASE / "external.json").read_text(encoding="utf-8"))
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def _members(candidate, bundle):
    from drlink_control_db import execution_candidate_members

    return execution_candidate_members(candidate, ("lib/drlink_web_authority.py",), bundle=bundle)


def _serving_web(root) -> bool:
    try:
        return json.loads((Path(root or "/") / "etc/drlink/config.json").read_text(encoding="utf-8")).get("web_publishing") is True
    except FileNotFoundError:
        return False


_UNSUPPORTED = ("WEB_PUBLISHING: that version cannot serve the hostnames this Server publishes. "
                "Run 'set server web-publishing disabled' first; no changes were applied")


def assert_candidate_serves_web(root, candidate, *, bundle=False):
    """Never replace the software under published names by one that does not know them."""
    if _serving_web(root) and not _members(candidate, bundle).get("lib/drlink_web_authority.py"):
        raise ValueError(_UNSUPPORTED)


def assert_payload_serves_web(root, payload):
    if _serving_web(root) and not (Path(payload) / "usr/local/lib/drlink/drlink_web_authority.py").is_file():
        raise ValueError(_UNSUPPORTED)


def _rows(plane):
    """Published names: FQDN services, and Port services being moved to a name."""
    select = ("SELECT p.*, c.hostname AS owner_hostname, c.label AS owner_label, c.trust_status, "
              "c.status AS owner_status, m.destination_name, m.destination_client_id, m.service_object_id, "
              "m.delete_pending, o.name AS service_name FROM published_services p "
              "JOIN clients c ON c.id=p.client_id "
              "LEFT JOIN remote_service_meta m ON m.service_id=p.id "
              "LEFT JOIN service_objects o ON o.id=m.service_object_id WHERE p.released=0 ")
    from drlink_web_names import names

    renamed = names(plane)
    for row in plane.conn.execute(select + "AND p.publication_mode='fqdn' ORDER BY p.id"):
        record = renamed.get(row["id"]) or {"key": row["id"], "previous": ()}
        yield row, row["public_hostname"], row["publication_intent_json"], False, record["key"], False
        for old in record["previous"]:
            yield row, old["hostname"], row["publication_intent_json"], False, old["key"], True
    for sid, moved in moving(plane).items():
        row = plane.conn.execute(select + "AND p.publication_mode='port' AND p.id=?", (sid,)).fetchone()
        if row is not None:
            yield row, moved["hostname"], {**moved["intent"], "desired_enabled": bool(row["enabled"])}, True, sid, False


def publications(plane) -> list:
    """One entry per published name. ``problem`` says why it cannot be served.

    ``id`` is the publication. ``key`` is one name of it at run time: while a
    name replaces another, both serve, each with connections of its own.
    """
    from drlink_runtime_policy import expected_proxy_name, proxy_map
    from drlink_v24_runtime import remote_service_proxy_id
    from drlink_upgrade_reconcile import server_target_projection_reason
    from frp_hostname import normalize_public_hostname

    proxies = None
    result, names = [], {}
    for row, hostname, settings, moving, key, previous in _rows(plane):
        entry = {"id": row["id"], "key": key, "previous": previous, "name": row["name"], "owner_id": row["client_id"],
                 "owner": row["owner_label"] or row["owner_hostname"] or row["client_id"],
                 "hostname": hostname, "moving_from_port": moving, "enabled": False, "problem": None,
                 "owner_active": (row["trust_status"] or "trusted") == "trusted" and str(
                     row["owner_status"] or "").lower() not in ("retired", "removed", "deleted")}
        result.append(entry)
        try:
            intent = _intent(settings)
            if not hostname or normalize_public_hostname(hostname) != hostname:
                raise ValueError("hostname is not valid")
            entry.update(
                application=intent["application"], scheme=intent["public_scheme"], tls_mode=intent["tls_mode"],
                serve="passthrough" if intent["tls_mode"] == "passthrough" else "http",
                target_host=row["target_host"], target_port=int(row["target_port"] or 0),
                target_mode=row["target_mode"], enabled=intent["desired_enabled"])
            if not entry["enabled"]:
                continue
            if hostname in names:
                names[hostname]["problem"] = entry["problem"] = "hostname is published twice"
                continue
            names[hostname] = entry
            if not entry["owner_active"]:
                raise ValueError("Managed Host is not active")
            if row["delete_pending"]:
                raise ValueError("Remote Service is being deleted")
            if not row["service_name"]:
                raise ValueError("Required Service Object is missing or invalid")
            changed = server_target_projection_reason(plane, row, row)
            if changed:
                raise ValueError(changed)
            proxy = expected_proxy_name(row["owner_hostname"] or "", row["client_id"], remote_service_proxy_id(row["name"]))
            proxies = proxy_map(plane)[0] if proxies is None else proxies
            if (proxies.get(proxy) or {}).get("published_id") != row["id"]:
                raise ValueError("Remote Service has no unique runtime name")
            # The Agent tells its services apart by the end of this name.
            entry["proxy_name"] = proxy if key == row["id"] else "n%s-%s" % (key.rpartition(".")[2], proxy)
            if len(entry["proxy_name"]) > 128:
                raise ValueError("Remote Service has too long a runtime name")
            if entry["serve"] == "http":
                entry["origin_host"] = intent.get("origin_host")
                if intent["application"] == "https":
                    entry["origin_tls_name"] = intent.get("origin_tls_name", hostname)
                    entry["origin_trust_ref"] = intent.get("origin_trust_ref")
                    if not entry["origin_trust_ref"]:
                        raise ValueError("HTTPS origin needs an origin trust reference")
        except (ValueError, TypeError, KeyError) as exc:
            entry["problem"] = str(exc)
        except Exception as exc:
            if type(exc).__name__ != "ControlPlaneError":
                raise
            entry["problem"] = str(exc)
    return result


def servable(entry) -> bool:
    return entry["enabled"] and not entry["problem"]


def access(plane, entry) -> dict:
    """Source networks that may use this publication."""
    from drlink_runtime_policy import _destination_for_service

    destination = _destination_for_service(plane, {
        "client_id": entry["owner_id"], "target_mode": entry["target_mode"], "target_host": entry["target_host"]})
    if not destination:
        return {"policy": "whitelist", "sources": []}
    return plane.compile_remote_access(destination, "tcp", entry["target_port"])


def read_lane(path: Path) -> dict:
    lane = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(lane, dict) or lane.get("schema") != 1 or lane.get("lane") != path.stem:
        raise ValueError("lane record is invalid")
    return lane


def compile_views(plane, root=None, idle=3600) -> tuple:
    """Relay views by lane, and why each published name that is missing is missing."""
    epoch = server_epoch(plane)
    directory, lanes, problems = views_dir(root), {}, {}
    # Only what is really absent counts as absent. Anything unreadable raises,
    # so that it stops new admissions instead of ending every connection.
    try:
        names = sorted(n for n in os.listdir(directory) if n.endswith(".json") and not n.startswith("."))
    except FileNotFoundError:
        names = []
    for name in names:
        try:
            lane = read_lane(directory / name)
        except FileNotFoundError:
            lane = {}           # removed since the listing
        # A lane made for other Server state gives nobody access.
        if lane.get("server_epoch") == epoch and lane["lane"] == lane_id(lane["owner"]):
            lanes[lane["owner"]] = lane
    views = {lane["lane"]: {**{k: lane[k] for k in ("owner", "address", "control_name", "control_port", "identity", "gate")},
                            "routes": []}
             for owner, lane in lanes.items()}
    trust = {}
    for entry in publications(plane):
        if not servable(entry):
            if entry["enabled"]:
                problems[entry["key"]] = entry["problem"]
            continue
        lane = lanes.get(entry["owner_id"])
        port = lane["ports"].get(entry["key"]) if lane else None
        if not port:
            problems[entry["key"]] = "the Agent's web connection is being prepared"
            continue
        route = {"id": entry["key"], "host": entry["hostname"], "serve": entry["serve"], "scheme": entry["scheme"],
                 "proxy": entry["proxy_name"], "port": port, "idle": idle, **access(plane, entry)}
        if entry.get("origin_host"):
            route["origin_host"] = entry["origin_host"]
        if entry.get("origin_trust_ref"):
            name = entry["origin_trust_ref"]
            if name not in trust:
                try:
                    trust[name] = (directory / "trust" / (name + ".pem")).read_text(encoding="ascii")
                except FileNotFoundError:
                    trust[name] = None
            if not trust[name]:
                problems[entry["key"]] = "origin trust %s is unavailable" % name
                continue
            route["origin_tls"] = {"tls_name": entry["origin_tls_name"], "trust_pem": trust[name]}
        views[lane["lane"]]["routes"].append(route)
    return epoch, views, problems


def frontend_settings(root, cfg):
    """What the frontend renderer serves for web publishing; None when it is off."""
    if cfg.get("web_publishing") is not True:
        return None
    try:
        settings = json.loads((Path(root or "/") / BASE / "frontend.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if settings.get("schema") != 1:
        raise ValueError("web publishing frontend settings are invalid")
    return settings


def settings_marker(settings) -> str:
    return "# DRLINK_WEB_PUBLISHING=" + hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()


def frontend_marker(root, cfg) -> str:
    """First line of a frontend configuration that serves exactly these settings."""
    settings = frontend_settings(root, cfg)
    return "" if settings is None else settings_marker(settings)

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


def _rows(plane):
    """Published names: FQDN services, and Port services being moved to a name."""
    select = ("SELECT p.*, c.hostname AS owner_hostname, c.label AS owner_label, c.trust_status, "
              "c.status AS owner_status, m.destination_name, m.destination_client_id, m.service_object_id, "
              "m.delete_pending, o.name AS service_name FROM published_services p "
              "JOIN clients c ON c.id=p.client_id "
              "LEFT JOIN remote_service_meta m ON m.service_id=p.id "
              "LEFT JOIN service_objects o ON o.id=m.service_object_id WHERE p.released=0 ")
    for row in plane.conn.execute(select + "AND p.publication_mode='fqdn' ORDER BY p.id"):
        yield row, row["public_hostname"], row["publication_intent_json"], False
    for record in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?", (MIGRATION_KEY + "*",)):
        moved = json.loads(record["value"])
        row = plane.conn.execute(select + "AND p.publication_mode='port' AND p.id=?",
                                 (record["key"][len(MIGRATION_KEY):],)).fetchone()
        if row is not None:
            yield row, moved["hostname"], moved["intent"], True


def publications(plane) -> list:
    """One entry per published name. ``problem`` says why it cannot be served."""
    from drlink_runtime_policy import build_proxy_map, expected_proxy_name
    from drlink_v24_runtime import remote_service_proxy_id
    from drlink_upgrade_reconcile import server_target_projection_reason
    from frp_hostname import normalize_public_hostname

    proxies = None
    result, names = [], {}
    for row, hostname, settings, moving in _rows(plane):
        entry = {"id": row["id"], "name": row["name"], "owner_id": row["client_id"],
                 "owner": row["owner_label"] or row["owner_hostname"] or row["client_id"],
                 "hostname": hostname, "moving_from_port": moving, "enabled": False, "problem": None}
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
            if (row["trust_status"] or "trusted") != "trusted" or str(row["owner_status"] or "").lower() in (
                    "retired", "removed", "deleted"):
                raise ValueError("Managed Host is not active")
            if row["delete_pending"]:
                raise ValueError("Remote Service is being deleted")
            if not row["service_name"]:
                raise ValueError("Required Service Object is missing or invalid")
            changed = server_target_projection_reason(plane, row, row)
            if changed:
                raise ValueError(changed)
            proxy = expected_proxy_name(row["owner_hostname"] or "", row["client_id"], remote_service_proxy_id(row["name"]))
            proxies = build_proxy_map(plane) if proxies is None else proxies
            if (proxies.get(proxy) or {}).get("published_id") != row["id"]:
                raise ValueError("Remote Service has no unique runtime name")
            entry["proxy_name"] = proxy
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
            continue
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
                problems[entry["id"]] = entry["problem"]
            continue
        lane = lanes.get(entry["owner_id"])
        port = lane["ports"].get(entry["id"]) if lane else None
        if not port:
            problems[entry["id"]] = "the Agent's web connection is being prepared"
            continue
        route = {"id": entry["id"], "host": entry["hostname"], "serve": entry["serve"], "scheme": entry["scheme"],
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
                problems[entry["id"]] = "origin trust %s is unavailable" % name
                continue
            route["origin_tls"] = {"tls_name": entry["origin_tls_name"], "trust_pem": trust[name]}
        views[lane["lane"]]["routes"].append(route)
    return epoch, views, problems

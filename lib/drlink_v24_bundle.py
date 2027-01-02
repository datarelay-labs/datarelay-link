#!/usr/bin/env python3
"""Canonical v2.4 ConfigurationBundle (master schema).

Supports both:
  configurationBundle:
    context: server|agent
    ...

and rejects malformed Markdown/prose pastes atomically.
"""
from __future__ import annotations

import copy
import io
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from drlink_control_db import ControlPlaneError, utc_now_iso
from drlink_control_plane import (
    ConcurrencyError,
    ConfirmationRequired,
    ControlPlane,
)
from drlink_configuration_bundle import (
    BundleError,
    MAX_BUNDLE_BYTES,
    NOT_UTF8,
    bundle_too_large_error,
    check_bundle_size,
    _load_yaml_reject_duplicate_keys,
    _public_yaml_error_detail,
)
import drlink_v24 as v24


def _yaml():
    try:
        import yaml as _mod
    except ImportError as exc:
        raise BundleError(
            "PyYAML is required for ConfigurationBundle YAML input and export.\n"
            "Install the python3-yaml (or PyYAML) package, then retry."
        ) from exc
    return _mod

SERVER_SECTIONS = (
    "networkObjects",
    "networkGroups",
    "serviceObjects",
    "serviceGroups",
    "permissionObjects",
    "permissionGroups",
    "remoteAccess",
    "internetAccess",
    "aiAccess",
)
AGENT_SECTIONS = ("remoteServices",)

NETWORK_OBJECT_KEYS = frozenset({"name", "type", "value", "state"})
NETWORK_GROUP_KEYS = frozenset({"name", "members", "state"})
SERVICE_OBJECT_KEYS = frozenset({"name", "type", "port", "application", "state"})
SERVICE_GROUP_KEYS = frozenset({"name", "members", "state"})
PERMISSION_OBJECT_KEYS = frozenset({"name", "permissions", "state"})
PERMISSION_GROUP_KEYS = frozenset({"name", "members", "state"})
REMOTE_SERVICE_KEYS = frozenset({"name", "destination", "service", "enabled", "publicHostname", "state", "publication"})
from frp_hostname import WEB_ORIGIN_FIELDS, WEB_ORIGIN_CLI_FIELDS, WEB_ORIGIN_BUNDLE_FIELDS, normalize_web_origin_fields
WEB_SERVICE_KEYS = REMOTE_SERVICE_KEYS | frozenset({"application", "publicScheme", "tlsMode", "hostnameIntent", *WEB_ORIGIN_BUNDLE_FIELDS.values()})
ACCESS_SECTION_KEYS = frozenset({"mode", "enforcement", "rules", "state"})
ACCESS_RULE_KEYS = frozenset(
    {"name", "source", "destination", "service", "enabled", "state", "mode", "expires"}
)
AI_RULE_KEYS = frozenset(
    {"name", "source", "destination", "permission", "paths", "execution", "job_timeout_seconds", "enabled", "state", "mode", "expires"}
)


def _bundle_error(msg: str) -> None:
    raise BundleError("ERROR:\n%s\n\nNo changes were applied." % msg)


def _require_mapping(item: Any, label: str) -> dict:
    if not isinstance(item, dict):
        _bundle_error("%s must be a mapping." % label)
    return item


def _require_string_keys(mapping: dict, label: str) -> None:
    bad = [k for k in mapping if not isinstance(k, str)]
    if bad:
        _bundle_error(
            "%s contains non-string field name(s): %s.\n\nField names must be text."
            % (label, ", ".join(repr(k) for k in bad))
        )


# Section shapes. null (or an omitted section) means "not declared" and leaves
# that part of the configuration unchanged; only `state: absent` removes or
# resets, so a malformed or empty value can never widen or clear policy.
_LIST_SECTIONS = frozenset(
    {"networkObjects", "networkGroups", "serviceObjects", "serviceGroups",
     "permissionObjects", "permissionGroups", "remoteServices"}
)
_ACCESS_SECTIONS = frozenset({"remoteAccess", "internetAccess", "aiAccess"})


def _validate_bundle_shape(body: dict) -> None:
    _require_string_keys(body, "configurationBundle")
    for key, value in body.items():
        if value is None:
            continue
        if key in _LIST_SECTIONS and not isinstance(value, list):
            _bundle_error(
                "%s must be a list of mappings.\n\nUse null or omit the section to leave it unchanged."
                % key
            )
        if key in _ACCESS_SECTIONS and not isinstance(value, dict):
            _bundle_error(
                "%s must be a mapping.\n\nUse null or omit the section to leave it unchanged."
                % key
            )


def _check_state_value(item: dict, label: str) -> None:
    state = item.get("state")
    if state is None:
        return
    if not isinstance(state, str) or state.lower() not in ("present", "absent"):
        _bundle_error(
            "%s has invalid state %r.\n\nAccepted values: present, absent." % (label, state)
        )


def _parse_port(value: Any, name: str) -> int:
    if isinstance(value, bool) or isinstance(value, float):
        _bundle_error("Service Object '%s' port must be an integer." % name)
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        port = int(value.strip())
    else:
        _bundle_error("Service Object '%s' port must be an integer." % name)
        raise AssertionError("unreachable")
    if port < 1 or port > 65535:
        _bundle_error("Service Object '%s' port must be between 1 and 65535." % name)
    return port


def _reject_unknown_keys(item: dict, allowed: frozenset, label: str) -> None:
    _require_string_keys(item, label)
    unknown = sorted(set(item.keys()) - set(allowed))
    if unknown:
        _bundle_error(
            "%s contains unknown field(s): %s.\n\nUnknown or misspelled fields are rejected."
            % (label, ", ".join(unknown))
        )


def _parse_bool_field(value: Any, *, field_name: str = "enabled") -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in ("true", "yes", "1", "enabled"):
            return True
        if token in ("false", "no", "0", "disabled"):
            return False
    _bundle_error(
        "Invalid %s value %r.\n\nAccepted values: true, false (YAML boolean preferred)."
        % (field_name, value)
    )
    raise AssertionError("unreachable")


def _materialize_enabled(item: dict, existing_enabled: Optional[bool]) -> bool:
    """Resolve effective enabled for plan/diff/apply.

    Contract:
      - explicit enabled true/false → that value
      - omitted on an existing resource → preserve existing enabled/disabled
      - omitted on a new resource → default True (current creation semantics)
    Mutates item['enabled'] to the effective bool so plan NO_CHANGE / security
    impact / apply all see the same desired value.
    """
    if "enabled" in item:
        return bool(item["enabled"])
    if existing_enabled is not None:
        item["enabled"] = bool(existing_enabled)
        return bool(existing_enabled)
    item["enabled"] = True
    return True


def _parse_enforcement(value: Any, *, family: str) -> str:
    """enabled: the Rules decide. disabled: the plane is stopped. bypassed: Remote Access without its Rules."""
    accepted = v24.ACCESS_STATES if family == "remote" else ("enabled", "disabled")
    if not isinstance(value, str):
        _bundle_error("enforcement must be one of the strings %s." % ", ".join(accepted))
    token = value.strip().lower()
    if token in accepted:
        return token
    _bundle_error(
        "Invalid enforcement value '%s'.\n\nAccepted values: %s." % (value, ", ".join(accepted))
    )
    raise AssertionError("unreachable")


def _parse_mode(value: Any, *, family: Optional[str] = None) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        _bundle_error("mode must be 'blacklist' or 'whitelist'.")
    token = value.strip().lower()
    if token in ("blacklist", "whitelist"):
        if family in ("internet", "ai") and token == "blacklist":
            _bundle_error(
                "%s Access is deny-by-default and supports mode 'whitelist' only."
                % ("Internet" if family == "internet" else "AI")
            )
        return token
    _bundle_error("Invalid mode '%s'.\n\nAccepted values: blacklist, whitelist." % value)
    raise AssertionError("unreachable")


def _require_name(item: dict, label: str) -> str:
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        _bundle_error("%s is missing required field 'name'." % label)
    return name.strip()


def _normalize_member_list(value: Any, label: str) -> list[str]:
    if value is None:
        _bundle_error("%s requires members." % label)
    if isinstance(value, str):
        return [p.strip() for p in value.split(",") if p.strip()]
    if isinstance(value, list):
        out = []
        for entry in value:
            if not isinstance(entry, str) or not entry.strip():
                _bundle_error("%s members must be a list of names." % label)
            out.append(entry.strip())
        return out
    _bundle_error("%s members must be a list or comma-separated string." % label)
    raise AssertionError("unreachable")


def _validate_network_object_item(item: dict) -> dict:
    item = _require_mapping(item, "networkObjects entry")
    _reject_unknown_keys(item, NETWORK_OBJECT_KEYS, "Network Object '%s'" % item.get("name", "?"))
    _absent_and_present_fields(item)
    name = _require_name(item, "Network Object")
    if str(item.get("state") or "").lower() == "absent":
        return {"name": name, "state": "absent"}
    ntype = str(item.get("type") or "").strip().lower()
    if ntype not in ("ip", "cidr", "fqdn"):
        _bundle_error(
            "Network Object '%s' has invalid type '%s'.\n\nAccepted: ip, cidr, fqdn."
            % (name, item.get("type"))
        )
    value = item.get("value")
    if value is None or (isinstance(value, str) and not value.strip()):
        _bundle_error(
            "Network Object '%s' is missing required field 'value'." % name
        )
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        _bundle_error("Network Object '%s' value must be a string." % name)
    return {"name": name, "type": ntype, "value": str(value).strip()}


def _validate_service_object_item(item: dict) -> dict:
    item = _require_mapping(item, "serviceObjects entry")
    _reject_unknown_keys(item, SERVICE_OBJECT_KEYS, "Service Object '%s'" % item.get("name", "?"))
    _absent_and_present_fields(item)
    name = _require_name(item, "Service Object")
    if str(item.get("state") or "").lower() == "absent":
        return {"name": name, "state": "absent"}
    stype = str(item.get("type") or "").strip().lower()
    if stype not in ("tcp", "udp", "fixed-tcp"):
        _bundle_error(
            "Service Object '%s' has invalid type '%s'.\n\nAccepted: tcp, udp, fixed-tcp."
            % (name, item.get("type"))
        )
    result = {"name": name, "type": stype, "port": _parse_port(item.get("port"), name)}
    if "application" in item:  # null takes the application away
        result["application"] = None if item["application"] is None else v24.validate_service_application(stype, item["application"])
    return result


def _validate_group_item(item: dict, *, kind: str, keys: frozenset, member_field: str = "members") -> dict:
    item = _require_mapping(item, "%s entry" % kind)
    _reject_unknown_keys(item, keys, "%s '%s'" % (kind, item.get("name", "?")))
    _absent_and_present_fields(item)
    name = _require_name(item, kind)
    if str(item.get("state") or "").lower() == "absent":
        return {"name": name, "state": "absent"}
    members = _normalize_member_list(item.get(member_field), "%s '%s'" % (kind, name))
    return {"name": name, member_field: members}


def _materialize_existing_server_resource_patch(
    plane: ControlPlane, section: str, item: dict
) -> dict:
    """Fill only omitted fields from an existing Server resource."""
    item = _require_mapping(item, "%s entry" % section)
    if str(item.get("state") or "").strip().lower() == "absent":
        return item
    name = str(item.get("name") or "").strip()
    if not name:
        return item
    out = dict(item)
    if section == "networkObjects":
        existing = plane.get_object(name)
        if existing is None or existing["origin"] == "managed":
            return item
        if "type" not in out:
            out["type"] = v24.display_network_type(existing["type"]).lower()
        if "value" not in out:
            values = plane._object_values(existing["id"])
            if values:
                out["value"] = str(values[0])
        return out
    if section == "networkGroups":
        existing = plane.get_object_group(name)
        if existing is None:
            return item
        if "members" not in out:
            out["members"] = [
                str(member["name"])
                for member in plane._expand_group_members(existing["id"], set())
            ]
        return out
    if section == "serviceObjects":
        existing = v24.get_service_object(plane, name)
        if existing is None:
            return item
        if "type" not in out:
            out["type"] = str(existing["type"])
        if "port" not in out:
            out["port"] = int(existing["port"])
        return out
    if section == "serviceGroups":
        existing = v24.get_service_group(plane, name)
        if existing is None:
            return item
        if "members" not in out:
            out["members"] = [
                str(row["name"])
                for row in plane.conn.execute(
                    "SELECT s.name FROM service_group_members m "
                    "JOIN service_objects s ON s.id = m.service_object_id "
                    "WHERE m.group_id = ? ORDER BY s.name COLLATE NOCASE",
                    (existing["id"],),
                )
            ]
        return out
    if section == "permissionObjects":
        existing = v24.get_permission_object(plane, name)
        if existing is None:
            return item
        if "permissions" not in out:
            out["permissions"] = [
                str(row["permission"])
                for row in plane.conn.execute(
                    "SELECT permission FROM permission_object_members "
                    "WHERE permission_object_id = ? ORDER BY permission",
                    (existing["id"],),
                )
            ]
        return out
    if section == "permissionGroups":
        existing = v24.get_permission_group(plane, name)
        if existing is None:
            return item
        if "members" not in out:
            out["members"] = [
                str(row["name"])
                for row in plane.conn.execute(
                    "SELECT p.name FROM permission_group_members m "
                    "JOIN permission_objects p ON p.id = m.permission_object_id "
                    "WHERE m.group_id = ? ORDER BY p.name COLLATE NOCASE",
                    (existing["id"],),
                )
            ]
        return out
    return item


def _materialize_existing_remote_service_patch(
    plane: ControlPlane, item: dict
) -> dict:
    """Fill omitted selector fields for an existing Agent patch."""
    item = _require_mapping(item, "remoteServices entry")
    name = str(item.get("name") or "").strip()
    if not name:
        return item
    # Pending FQDN reservations are server-owned; the legacy Agent Bundle
    # cannot treat their absence from the runtime table as a successful no-op.
    if plane.conn.execute(
        "SELECT 1 FROM agent_object_catalog WHERE kind='pending-web-publication' "
        "AND name=? COLLATE NOCASE", (name,),
    ).fetchone():
        _bundle_error("Remote Service '%s' has a pending FQDN reservation; do not interpret it as a legacy port publication." % name)
    if str(item.get("state") or "").strip().lower() == "absent":
        return item
    existing = plane.conn.execute(
        "SELECT destination, service_object FROM agent_remote_services "
        "WHERE name = ? COLLATE NOCASE AND delete_pending = 0",
        (name,),
    ).fetchone()
    if existing is None:
        return item
    materialized = dict(item)
    if "destination" not in materialized:
        materialized["destination"] = str(existing["destination"])
    if "service" not in materialized:
        materialized["service"] = str(existing["service_object"])
    return materialized


def _validate_remote_service_item(item: dict) -> dict:
    item = _require_mapping(item, "remoteServices entry")
    _reject_unknown_keys(item, REMOTE_SERVICE_KEYS, "Remote Service '%s'" % item.get("name", "?"))
    _absent_and_present_fields(item, identity_fields=("publication",))
    name = _require_name(item, "Remote Service")
    if "publication" in item and item["publication"] != "port":
        _bundle_error("Remote Service '%s': unsupported port publication mode" % name)
    if str(item.get("state") or "").lower() == "absent":
        return {"name":name,"state":"absent", **({"publication":"port"} if "publication" in item else {})}
    dest = item.get("destination")
    svc = item.get("service")
    if not isinstance(dest, str) or not dest.strip():
        _bundle_error("Remote Service '%s' is missing required field 'destination'." % name)
    if not isinstance(svc, str) or not svc.strip():
        _bundle_error("Remote Service '%s' is missing required field 'service'." % name)
    if "publicHostname" in item:
        if item["publicHostname"] is not None and not isinstance(item["publicHostname"], str):
            _bundle_error("Remote Service '%s': public hostname must be a string or null" % name)
    out = {
        "name": name,
        "destination": dest.strip(),
        "service": svc.strip(),
        **({"publication":"port"} if "publication" in item else {}),
    }
    if "enabled" in item:
        out["enabled"] = _parse_bool_field(item.get("enabled"))
    if "publicHostname" in item:
        # Omission preserves the stored alias; explicit YAML null is the
        # documented clear operation, equivalent to the legacy empty string.
        out["publicHostname"] = "" if item["publicHostname"] is None else item["publicHostname"]
    return out


def _pending_web_bundle_catalog(plane, entries):
    """Read-only online review for explicit or last-observed FQDN names."""
    import drlink_mgmt_sync as mgmt
    names = {str(i.get("name", "")).strip().casefold() for i in entries if isinstance(i, dict)}
    cached = {str(r["name"]).casefold() for r in plane.conn.execute(
        "SELECT name FROM agent_object_catalog WHERE kind='pending-web-publication'")}
    explicit = any(isinstance(i, dict) and (i.get("publication") == "fqdn" or
                   bool(set(i) & (WEB_SERVICE_KEYS - REMOTE_SERVICE_KEYS))) for i in entries)
    # The cache can miss reservations created by the managed Server CLI.
    # Review live authority for every online named edit, not only deletes.
    opportunistic = bool(names) and mgmt.use_live_mgmt_path(plane.root) and v24.detect_server_reachable(plane, plane.root)
    if not explicit and not (names & cached) and not opportunistic:
        return None, {}, cached
    try:
        catalog = mgmt.fetch_server_catalog(root=plane.root)
        if "pendingWebPublicationCAS" not in catalog and not explicit and not (names & cached):
            return None, {}, cached  # legacy Server, no known FQDN intent
        epoch, rows = mgmt.pending_web_catalog_records(catalog)
    except mgmt.MgmtUnavailableError as exc:
        if not explicit and not (names & cached):
            return None, {}, cached
        raise BundleError("Cannot review pending FQDN configuration without a current authenticated Server catalog. No changes were applied.") from exc
    except (ControlPlaneError, OSError, ValueError) as exc:
        raise BundleError("Cannot review pending FQDN configuration without a current authenticated Server catalog. No changes were applied.") from exc
    return catalog, {r["name"].casefold(): r for r in rows}, cached


def _new_web_fqdn_first_item(plane, item, catalog):
    """A new bare (name/destination/service/enabled) item on an Agent whose Server confirms support."""
    if catalog is None or not isinstance(item.get("name"), str):
        return False
    fields = {k: v for k, v in item.items() if k != "name"}
    if "publicHostname" in fields:      # YAML null clears a Port service's hostname
        fields["hostname"] = fields.pop("publicHostname") or "none"
    if str(fields.get("state") or "").strip().lower() == "present":
        fields.pop("state")
    if not v24.fqdn_first_fields_eligible(fields):
        return False
    return v24.agent_new_web_fqdn_first(plane, item["name"].strip(), fields["service"], catalog=catalog, fields=fields)


def _prepare_pending_web_change(plane, item, current, catalog):
    """Create a reviewed, pending-only change; no live mutation during planning."""
    from frp_hostname import normalize_requested_hostname
    item = _require_mapping(item, "remoteServices entry")
    name = v24.validate_public_name(_require_name(item, "Remote Service"), "Remote Service name")
    _reject_unknown_keys(item, WEB_SERVICE_KEYS, "Remote Service '%s'" % name)
    _absent_and_present_fields(item, identity_fields=("publication",))
    epoch = catalog["pendingWebPublicationEpoch"]
    version = v24._pending_web_version(current)
    change = {"kind":"pending-web-publication", "name":name,
              "reviewed":(epoch, version["id"], version["generation"]),
              "observed":current}
    if plane.conn.execute("SELECT 1 FROM agent_remote_services WHERE name=? COLLATE NOCASE", (name,)).fetchone() or any(
            str(r.get("name","")).casefold() == name.casefold() for r in catalog.get("ownedRemoteServices", [])):
        _bundle_error("Remote Service '%s': existing port publication requires reviewed migration" % name)
    change["prior_selector_review"] = None
    if current:
        if any(k in current for k in WEB_ORIGIN_FIELDS) and (type(catalog.get("pendingWebOriginIntent")) is not int or catalog["pendingWebOriginIntent"]!=1):
            _bundle_error("Server does not support reviewed web origin intent")
        import drlink_mgmt_sync as mgmt
        if type(catalog.get("pendingWebPriorSelectorCAS")) is not int or catalog["pendingWebPriorSelectorCAS"] != 1:
            _bundle_error("Server cannot fence the prior FQDN selector during Bundle Apply")
        change["prior_selector_review"] = mgmt.pending_web_selector_review(catalog,current["destination"],current["service"])
        v24._pending_web_restore_fields(current)
        if current["hostname_intent"] == "auto" and (type(catalog.get("pendingWebAssignedHostname")) is not int
                                                      or catalog["pendingWebAssignedHostname"] != 1):
            _bundle_error("Server cannot restore existing automatic pending FQDN")
    if item.get("publication", "fqdn") != "fqdn":
        _bundle_error("Remote Service '%s': FQDN to port migration requires separate review" % name)
    if str(item.get("state") or "").lower() == "absent":
        change.update(op="DELETE" if current else "NO_CHANGE",
                      item={"name":name,"state":"absent","publication":"fqdn"})
        return change
    prior = current or {}
    dest = item.get("destination", prior.get("destination", "this-host"))
    service = item.get("service", prior.get("service"))
    if not isinstance(dest, str) or not dest.strip() or not isinstance(service, str) or not service.strip():
        _bundle_error("Remote Service '%s': FQDN requires destination and service" % name)
    dest, service = dest.strip(), service.strip()
    objects = [r for r in catalog.get("serviceObjects", []) if str(r.get("name","")).casefold() == service.casefold()]
    if len(objects) != 1 or objects[0].get("type") != "tcp":
        _bundle_error("Remote Service '%s': FQDN requires a Server ordinary TCP Service Object" % name)
    obj = objects[0]
    import drlink_mgmt_sync as mgmt
    selector = mgmt.pending_web_selector_review(catalog,dest,service)
    app = item.get("application", prior.get("application", obj.get("application")))
    scheme = item.get("publicScheme", prior.get("public_scheme", app))
    tls = item.get("tlsMode", prior.get("tls_mode") if current and scheme == prior.get("public_scheme")
                   else ("server" if scheme == "https" else None))
    if (app not in ("http","https") or scheme not in ("http","https")
            or (scheme == "http" and tls is not None)
            or (scheme == "https" and tls not in ("server","passthrough"))
            or (tls == "passthrough" and app != "https")
            or (app == "https" and scheme == "http" and "publicScheme" not in item
                and not (prior.get("application") == "https" and prior.get("public_scheme") == "http"))):
        _bundle_error("Remote Service '%s': invalid or implicit FQDN application/public scheme/TLS mode" % name)
    origin_patch={k:item[v] for k,v in WEB_ORIGIN_BUNDLE_FIELDS.items() if v in item}
    origin_prior={k:prior[k] for k in WEB_ORIGIN_FIELDS if k in prior}
    if (origin_patch or origin_prior) and (type(catalog.get("pendingWebOriginIntent")) is not int or catalog["pendingWebOriginIntent"]!=1):
        _bundle_error("Server does not support reviewed web origin intent")
    try:
        origin=normalize_web_origin_fields({**origin_prior,**origin_patch},application=app,tls_mode=tls)
    except ValueError as exc:
        _bundle_error("Remote Service '%s': %s" % (name,exc))
    intent = item.get("hostnameIntent",
                      "explicit" if "publicHostname" in item and str(item["publicHostname"]).strip().casefold() != "auto"
                      else "auto" if "publicHostname" in item else prior.get("hostname_intent", "auto"))
    if intent not in ("auto","explicit"):
        _bundle_error("Remote Service '%s': pending FQDN requires auto or explicit hostname intent" % name)
    hostname = item.get("publicHostname")
    named = "publicHostname" in item
    if named and str(hostname).strip().casefold() == "auto":
        # The same as leaving the name out: the Server chooses it.
        if intent != "auto":
            _bundle_error("Remote Service '%s': publicHostname auto needs hostnameIntent auto" % name)
        hostname, named = None, False
    if not named and intent == prior.get("hostname_intent"):
        hostname = prior.get("public_hostname")
    try:
        if hostname is not None:
            if not isinstance(hostname, str) or not hostname.strip():
                raise ValueError("publicHostname must be a DNS name")
            canonical = normalize_requested_hostname(hostname, catalog.get("pendingWebDomain") or None)
            if "." not in canonical:
                raise ValueError("publicHostname %s needs a Server with a publication-domain" % hostname)
            if not canonical or (intent == "auto" and canonical != hostname):
                raise ValueError("assigned automatic FQDN must be canonical")
            hostname = canonical
        elif named or intent == "explicit":
            raise ValueError("pending FQDN cannot clear its hostname")
        if intent == "auto" and hostname and (type(catalog.get("pendingWebAssignedHostname")) is not int
                                                or catalog["pendingWebAssignedHostname"] != 1):
            raise ValueError("Server cannot restore exact automatic FQDN")
    except (ValueError, TypeError) as exc:
        _bundle_error("Remote Service '%s': %s" % (name, exc))
    enabled = (_parse_bool_field(item["enabled"]) if "enabled" in item else prior.get("desired_enabled", True))
    normalized = {"name":name,"publication":"fqdn","destination":dest,"service":str(obj["name"]),
                  "enabled":enabled,"application":app,"publicScheme":scheme,"tlsMode":tls,
                  "hostnameIntent":intent}
    for k,v in WEB_ORIGIN_BUNDLE_FIELDS.items():
        if k in origin or k in origin_prior or k in origin_patch:
            normalized[v]=origin.get(k)
    if hostname:
        normalized["publicHostname"] = hostname
    desired = {"destination":dest,"service":str(obj["name"]),"desired_enabled":enabled,
               "application":app,"public_scheme":scheme,"tls_mode":tls,
               "hostname_intent":intent,"public_hostname":hostname,**origin}
    change.update(op="NO_CHANGE" if current and v24._pending_web_desired(current) == desired else "SET",
                  item=normalized)
    # Final re-diff must not substitute a changed object for a reviewed selector.
    change["service_review"] = selector
    return change


def _normalize_bundle_expires(name: str, value: Any) -> str:
    """Validate a Rule ``expires`` value; return the token to apply.

    ``never`` / null clear the expiry, ``24h`` style durations resolve once at the
    committed mutation, and an RFC3339 timestamp with offset is kept (a past one is
    accepted so an exported, already-expired Rule restores as expired).
    """
    import datetime as _dt

    import drlink_rule_expiry as rx

    if value is None:
        return "never"
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            _bundle_error("Rule '%s' expires needs a UTC offset (RFC3339), 24h style duration or never." % name)
        value = value.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not isinstance(value, str):
        _bundle_error("Rule '%s' expires must be 24h, an RFC3339 timestamp with offset, or never." % name)
    try:
        rx.parse_expires(value, allow_past=True)
    except ValueError as exc:
        _bundle_error("Rule '%s': %s" % (name, exc))
    return value


def _validate_access_rule(item: dict, *, family: str) -> dict:
    keys = AI_RULE_KEYS if family == "ai" else ACCESS_RULE_KEYS
    item = _require_mapping(item, "%s rule" % family)
    _reject_unknown_keys(item, keys, "%s Access Rule '%s'" % (family.title(), item.get("name", "?")))
    # Tolerate common misspelling by rejecting explicitly if present under wrong key — already covered by unknown keys
    _absent_and_present_fields(item)
    name = _require_name(item, "%s Access Rule" % family.title())
    if str(item.get("state") or "").lower() == "absent":
        return {"name": name, "state": "absent"}
    source = item.get("source")
    destination = item.get("destination")
    if not isinstance(source, str) or not source.strip():
        _bundle_error("Rule '%s' is missing required field 'source'." % name)
    if not isinstance(destination, str) or not destination.strip():
        _bundle_error("Rule '%s' is missing required field 'destination'." % name)
    out = {
        "name": name,
        "source": source.strip(),
        "destination": destination.strip(),
    }
    if "enabled" in item:
        out["enabled"] = _parse_bool_field(item.get("enabled"))
    if item.get("mode") is not None:
        out["mode"] = _parse_mode(item.get("mode"), family=family)
    if "expires" in item:
        out["expires"] = _normalize_bundle_expires(name, item.get("expires"))
    if family == "ai":
        perm = item.get("permission")
        if not isinstance(perm, str) or not perm.strip():
            _bundle_error("Rule '%s' is missing required field 'permission'." % name)
        out["permission"] = perm.strip()
        if "job_timeout_seconds" in item:
            cap = item["job_timeout_seconds"]
            if cap is not None and (isinstance(cap, bool) or not isinstance(cap, int) or not 1 <= cap <= 86400):
                _bundle_error("Rule '%s': job_timeout_seconds must be null or an integer from 1 to 86400." % name)
            out["job_timeout_seconds"] = cap
        if "execution" in item:
            try:
                out["execution"] = None if item["execution"] is None else v24.normalize_uei_execution_binding(item["execution"])
            except ControlPlaneError as exc:
                _bundle_error("Rule '%s': %s" % (name, exc))
        if "paths" in item:
            raw_paths = item.get("paths")
            if raw_paths is None:
                cleaned = []
            elif isinstance(raw_paths, str):
                cleaned = v24.parse_ai_paths_field(raw_paths)
            elif isinstance(raw_paths, list):
                cleaned = []
                for entry in raw_paths:
                    if not isinstance(entry, str) or not entry.strip():
                        _bundle_error(
                            "Rule '%s' paths entries must be non-empty strings." % name
                        )
                    cleaned.append(entry.strip())
            else:
                _bundle_error(
                    "Rule '%s' paths must be a list of strings or a comma-separated string."
                    % name
                )
            try:
                out["paths"] = v24._normalize_path_scope_patterns(cleaned)
            except ControlPlaneError as exc:
                _bundle_error("Rule '%s': %s" % (name, exc))
    else:
        svc = item.get("service")
        if not isinstance(svc, str) or not svc.strip():
            _bundle_error("Rule '%s' is missing required field 'service'." % name)
        out["service"] = svc.strip()
    return out


def _validate_access_section(section: Any, *, key: str, family: str) -> dict:
    section = _require_mapping(section, key)
    _reject_unknown_keys(section, ACCESS_SECTION_KEYS, key)
    _check_state_value(section, key)
    if str(section.get("state") or "").lower() == "absent":
        extras = {k for k in section.keys() if k not in ("state",)}
        if extras:
            _bundle_error("%s declares state: absent with other fields." % key)
        return {"state": "absent"}
    out: dict[str, Any] = {}
    if "mode" in section:
        out["mode"] = _parse_mode(section.get("mode"), family=family)
    if section.get("enforcement") is not None:
        out["enforcement"] = _parse_enforcement(section["enforcement"], family=family)
    if "rules" in section:
        if not isinstance(section["rules"], list):
            _bundle_error("%s.rules must be a list." % key)
        out["rules"] = [_validate_access_rule(r, family=family) for r in section["rules"]]
    return out


def _effective_public_name_set(db_names: Iterable[str], items: list[dict]) -> set[str]:
    """Post-apply public-name set after Bundle creates/updates/absent deletes."""
    names = {str(n or "").lower() for n in db_names if n}
    for item in items:
        key = str(item.get("name") or "").lower()
        if not key:
            continue
        if item.get("state") == "absent":
            names.discard(key)
        else:
            names.add(key)
    return names


def _reject_cross_kind_public_name_overlap(
    object_names: set[str],
    group_names: set[str],
    *,
    object_kind: str,
    group_kind: str,
) -> None:
    overlap = sorted(object_names & group_names)
    if not overlap:
        return
    name = overlap[0]
    extra = ""
    if len(overlap) > 1:
        extra = "\nAdditional ambiguous names: %s." % ", ".join(overlap[1:])
    _bundle_error(
        "Public name '%s' is ambiguous because both a %s and a %s would exist.%s\n\n"
        "%s and %s names must be unique across that selector namespace."
        % (name, object_kind, group_kind, extra, object_kind, group_kind)
    )


def _validate_bundle_group_members(
    items: list[dict],
    *,
    available_members: set[str],
    group_kind: str,
    member_kind: str,
) -> None:
    """Validate Group members against the post-Bundle dependency catalog."""
    for item in items:
        if item.get("state") == "absent":
            continue
        group_name = str(item.get("name") or "")
        for member in item.get("members") or []:
            if str(member).lower() in available_members:
                continue
            _bundle_error(
                "Required %s '%s' does not exist for %s '%s'.\n\n"
                "Create it in the same ConfigurationBundle\n"
                "or create it before applying the Group."
                % (member_kind, member, group_kind, group_name)
            )


def _ai_rule_view(plane: ControlPlane, row) -> dict:
    principal = plane.conn.execute(
        "SELECT name FROM ai_principals WHERE id = ?", (row["source_identity_id"],)
    ).fetchone()
    dest = "-"
    kind = row["destination_ref_kind"]
    if kind == "object":
        obj = plane.conn.execute(
            "SELECT name FROM objects WHERE id = ?", (row["destination_ref_id"],)
        ).fetchone()
        dest = obj["name"] if obj else dest
    elif kind == "group":
        g = plane.conn.execute(
            "SELECT name FROM object_groups WHERE id = ?", (row["destination_ref_id"],)
        ).fetchone()
        dest = g["name"] if g else dest
    elif kind == v24.TRUSTED_MANAGED_HOSTS_KIND and row["destination_ref_id"] == v24.TRUSTED_MANAGED_HOSTS_REF_ID:
        dest = v24.TRUSTED_MANAGED_HOSTS_TARGET
    elif kind == v24.MANAGED_HOST_GROUP_KIND:
        dest = v24.MANAGED_HOST_GROUP_PREFIX + str(row["destination_ref_id"])
    elif kind == "server" and row["destination_ref_id"] == v24.SERVER_SELF_REF_ID:
        dest = v24.SERVER_SELF_TARGET
    elif kind == "client":
        c = plane.conn.execute(
            "SELECT COALESCE(label, hostname, id) AS name FROM clients WHERE id = ?",
            (row["destination_ref_id"],),
        ).fetchone()
        dest = c["name"] if c else dest
    if dest == v24.SERVER_SELF_TARGET and kind != "server":
        _bundle_error(
            "Cannot serialize a legacy Network Object using the reserved Server "
            "target name 'server:self'. Rename that Object before exporting or "
            "patching its AI Access Rule.")
    if dest == v24.TRUSTED_MANAGED_HOSTS_TARGET and kind != v24.TRUSTED_MANAGED_HOSTS_KIND:
        _bundle_error("Cannot serialize a Network Object using the reserved dynamic Managed Host selector.")
    if dest.startswith(v24.MANAGED_HOST_GROUP_PREFIX) and kind != v24.MANAGED_HOST_GROUP_KIND:
        _bundle_error("Cannot serialize a Network Object using the reserved Managed Host Group selector.")
    perm = "-"
    pkind = row["permission_ref_kind"]
    if pkind == "permission_object":
        p = plane.conn.execute(
            "SELECT name FROM permission_objects WHERE id = ?", (row["permission_ref_id"],)
        ).fetchone()
        perm = p["name"] if p else perm
    elif pkind == "permission_group":
        g = plane.conn.execute(
            "SELECT name FROM permission_groups WHERE id = ?", (row["permission_ref_id"],)
        ).fetchone()
        perm = g["name"] if g else perm
    return {
        "source": principal["name"] if principal else "-",
        "destination": dest,
        "permission": perm,
        "job_timeout_seconds": row["job_timeout_seconds"] if "job_timeout_seconds" in row.keys() else None,
        "enabled": bool(row["enabled"]),
        "expires_at": row["expires_at"] if "expires_at" in row.keys() else None,
        "destination_kind": kind,
        "permission_kind": pkind,
        "paths": v24.list_ai_policy_path_scopes(plane, row["name"]),
        "execution": v24.ai_rule_execution(row),
    }


def _materialize_existing_access_rule_patch(
    plane: ControlPlane, family: str, item: dict
) -> dict:
    """Fill omitted fields from an existing Access Rule."""
    item = _require_mapping(item, "%s rule" % family)
    if str(item.get("state") or "").strip().lower() == "absent":
        return item
    name = str(item.get("name") or "").strip()
    if not name:
        return item
    out = dict(item)
    if family == "ai":
        existing = plane.conn.execute(
            "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
            (name,),
        ).fetchone()
        if existing is None:
            return item
        view = _ai_rule_view(plane, existing)
        for field in ("source", "destination", "permission", "enabled", "paths", "execution",
                      "job_timeout_seconds"):
            if field not in out and view[field] is not None:
                out[field] = copy.deepcopy(view[field])
        if "expires" not in out and view.get("expires_at"):
            out["expires"] = view["expires_at"]
        return out

    existing = plane._get_rule(family, name)
    if existing is None:
        return item
    view = plane._rule_view(existing)
    sources = list(view.get("sources") or [])
    destinations = list(view.get("destinations") or [])
    if "source" not in out and len(sources) == 1:
        out["source"] = sources[0]
    if "destination" not in out and len(destinations) == 1:
        out["destination"] = destinations[0]
    if "enabled" not in out:
        out["enabled"] = bool(view["enabled"])
    if "expires" not in out and view.get("expires_at"):
        out["expires"] = view["expires_at"]
    if "service" not in out:
        ref = plane.conn.execute(
            "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ?",
            (existing["id"],),
        ).fetchone()
        if ref and ref["ref_kind"] == "service_object":
            row = plane.conn.execute(
                "SELECT name FROM service_objects WHERE id = ?", (ref["ref_id"],)
            ).fetchone()
            if row:
                out["service"] = row["name"]
        elif ref and ref["ref_kind"] == "service_group":
            row = plane.conn.execute(
                "SELECT name FROM service_groups WHERE id = ?", (ref["ref_id"],)
            ).fetchone()
            if row:
                out["service"] = row["name"]
    return out


def _expiry_matches(existing_at: Optional[str], desired: dict) -> bool:
    """Omitted keeps the stored value; a relative duration always re-resolves (a change)."""
    import drlink_rule_expiry as rx

    if "expires" not in desired:
        return True
    token = desired["expires"]
    if rx.is_relative(token):
        return False
    return rx.parse_expires(token, allow_past=True) == (existing_at or None)


def _rule_matches_desired(plane: ControlPlane, family: str, existing, desired: dict) -> bool:
    if family == "ai":
        view = _ai_rule_view(plane, existing)
        if not _expiry_matches(view.get("expires_at"), desired):
            return False
        if "enabled" in desired and bool(view["enabled"]) != bool(desired["enabled"]):
            return False
        if str(view["source"] or "").lower() != str(desired.get("source") or "").lower():
            return False
        if str(view["destination"] or "").lower() != str(desired.get("destination") or "").lower():
            return False
        if str(view["permission"] or "").lower() != str(desired.get("permission") or "").lower():
            return False
        if "paths" in desired:
            # Unlike names, paths that differ only in letter case are different paths.
            if set(view.get("paths") or []) != set(desired.get("paths") or []):
                return False
        if "execution" in desired and desired["execution"] != view["execution"]:
            return False
        if ("job_timeout_seconds" in desired
                and desired["job_timeout_seconds"] != view.get("job_timeout_seconds")):
            return False
        return True
    view = plane._rule_view(existing)
    if not _expiry_matches(view.get("expires_at"), desired):
        return False
    if "enabled" in desired and bool(view["enabled"]) != bool(desired["enabled"]):
        return False
    sources = [str(value or "").lower() for value in (view.get("sources") or [])]
    destinations = [str(value or "").lower() for value in (view.get("destinations") or [])]
    if sources != [str(desired.get("source") or "").lower()]:
        return False
    if destinations != [str(desired.get("destination") or "").lower()]:
        return False
    # service object name
    ref = plane.conn.execute(
        "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ?", (existing["id"],)
    ).fetchone()
    svc_name = None
    if ref and ref["ref_kind"] == "service_object":
        sobj = plane.conn.execute(
            "SELECT name FROM service_objects WHERE id = ?", (ref["ref_id"],)
        ).fetchone()
        svc_name = sobj["name"] if sobj else None
    elif ref and ref["ref_kind"] == "service_group":
        sgrp = plane.conn.execute(
            "SELECT name FROM service_groups WHERE id = ?", (ref["ref_id"],)
        ).fetchone()
        svc_name = sgrp["name"] if sgrp else None
    return str(svc_name or "").lower() == str(desired.get("service") or "").lower()


def _group_members_equal(existing: list[str], desired: list[str]) -> bool:
    return {m.lower() for m in existing} == {m.lower() for m in desired}


def _security_impact_for_plan(plane: ControlPlane, context: str, body: dict, changes: list[dict]) -> tuple[list[str], list[dict]]:
    impact: list[str] = []
    structured: list[dict] = []

    def add(text: str, *, broaden=False, narrow=False, detail=None):
        if text not in impact:
            impact.append(text)
        structured.append(dict(detail) if detail is not None else {
            "access_broadened": broaden,
            "access_narrowed": narrow,
            "requires_confirmation": True,
        })

    if context == "agent":
        for c in changes:
            if c.get("kind") != "remote-service" or c.get("op") != "SET":
                continue
            item = c.get("item") or {}
            old = plane.conn.execute(
                "SELECT destination,service_object FROM agent_remote_services WHERE name=? COLLATE NOCASE AND delete_pending=0",
                (c.get("name"),),
            ).fetchone()
            if old is None:
                continue
            before = {"destination": old["destination"], "service": old["service_object"]}
            after = {"destination": item.get("destination", old["destination"]),
                     "service": item.get("service", old["service_object"])}
            if before != after:
                add("WARNING: Remote Service '%s' changes its destination or service.\nBefore: %s\nAfter: %s\nReview the published traffic target." %
                    (c.get("name"), json.dumps(before, sort_keys=True), json.dumps(after, sort_keys=True)), broaden=True)
        return impact, structured
    if context != "server":
        return impact, structured
    for family, key, title in (
        ("remote", "remoteAccess", "Remote Access"),
        ("internet", "internetAccess", "Internet Access"),
        ("ai", "aiAccess", "AI Access"),
    ):
        section = body.get(key)
        if not section:
            continue
        pol = v24.get_access_policy(plane, family)
        if section.get("state") == "absent" and pol.get("mode") is not None:
            effective = "DENY ALL"
            add(
                "WARNING: This change resets %s.\nBefore: mode=%s enforcement=%s\nAfter: mode removed / rules removed / Effective: %s"
                % (title, pol.get("mode"), pol.get("enforcement"), effective),
                narrow=True,
            )
            continue
        want_enf = section.get("enforcement")
        current_enf = str(pol.get("enforcement") or "enabled").lower()
        if want_enf == "disabled" and current_enf == "enabled":
            count = v24._count_blocking_rules(plane, family if family != "ai" else "ai")
            if family in ("internet", "ai"):
                add(
                    "WARNING: This change disables %s fail-closed.\nBefore:\n  %s\n  Enforcement: ENABLED\n  Effective enabled rules: %s\nAfter:\n  %s\n  Enforcement: DISABLED\n  Effective result: DENY ALL"
                    % (title, str(pol.get("mode") or "-").upper(), count, str(section.get("mode") or pol.get("mode") or "-").upper()),
                    narrow=True,
                )
            else:
                change = v24.enforcement_impact(plane, family, want_enf, mode=section.get("mode"))
                if change:
                    add("WARNING: %s\nBefore:\n  %s\nAfter:\n  %s" % (change["warning"], change["before"], change["after"]),
                        broaden=change["access_broadened"], narrow=change["access_narrowed"])
        elif family == "remote" and want_enf and want_enf != current_enf:
            change = v24.enforcement_impact(plane, family, want_enf, mode=section.get("mode"))
            if change:
                add("WARNING: %s\nBefore:\n  %s\nAfter:\n  %s" % (change["warning"], change["before"], change["after"]),
                    broaden=change["access_broadened"], narrow=change["access_narrowed"])
        elif want_enf == "enabled" and current_enf == "disabled" and family in ("internet", "ai"):
            count = v24._count_blocking_rules(plane, family)
            if str(section.get("mode") or pol.get("mode") or "").lower() == "whitelist" and count:
                add(
                    "WARNING: This change may broaden %s by re-enabling %s existing WHITELIST Rule(s)."
                    % (title, count), broaden=True,
                )
        # last blacklist rule deletion / disable
        if pol.get("mode") == "blacklist" and str(pol.get("enforcement")).lower() == "enabled":
            enabled_before = v24._count_blocking_rules(plane, family if family != "ai" else "ai")
            deleting = 0
            disabling = 0
            for rule in section.get("rules") or []:
                if family == "ai":
                    row = plane.conn.execute(
                        "SELECT enabled FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
                        (rule.get("name"),),
                    ).fetchone()
                else:
                    row = plane._get_rule(family, rule.get("name"))
                if not row or not bool(row["enabled"]):
                    continue
                if rule.get("state") == "absent":
                    deleting += 1
                elif rule.get("enabled") is False:
                    disabling += 1
            if enabled_before > 0 and enabled_before - deleting - disabling <= 0:
                add(
                    "WARNING: This change broadens %s by removing the last BLACKLIST blocking Rule."
                    % title, broaden=True,
                )
            elif deleting or disabling:
                add(
                    "WARNING: This change broadens %s by removing %d of %d BLACKLIST blocking Rules."
                    % (title, deleting + disabling, enabled_before), broaden=True,
                )
        # whitelist → zero enabled rules after merge with authoritative state
        want_mode = section.get("mode") or pol.get("mode")
        if (family == "remote" and want_mode == "blacklist" and pol.get("mode") is None
                and str(section.get("enforcement") or current_enf).lower() == "enabled"):
            change = v24.first_blacklist_impact()
            add("WARNING: %s\nBefore: %s\nAfter: %s" % (change["warning"], change["before"], change["after"]), broaden=True)
        if want_mode == "whitelist":
            rules = section.get("rules")
            if rules is not None:
                if family == "ai":
                    current = {
                        str(r["name"])
                        for r in plane.conn.execute(
                            "SELECT name FROM ai_policy_rules WHERE enabled = 1"
                        )
                    }
                else:
                    current = {
                        str(r["name"])
                        for r in plane.conn.execute(
                            "SELECT name FROM policy_rules WHERE plane = ? AND enabled = 1",
                            (family,),
                        )
                    }
                for rule in rules:
                    name = str(rule.get("name") or "").strip()
                    if not name:
                        continue
                    if rule.get("state") == "absent":
                        current.discard(name)
                        # case-insensitive discard
                        current = {n for n in current if n.lower() != name.lower()}
                    elif rule.get("enabled") is False:
                        current = {n for n in current if n.lower() != name.lower()}
                    else:
                        # enabled true/default → present after apply
                        current = {n for n in current if n.lower() != name.lower()}
                        current.add(name)
                enabled_after = len(current)
                if enabled_after == 0 and str(
                    section.get("enforcement") or pol.get("enforcement")
                ).lower() != "disabled":
                    add(
                        "WARNING: This change narrows %s; WHITELIST with zero "
                        "enabled Rules → DENY ALL." % title, narrow=True,
                    )

        # Rule mutations: WHITELIST enable and BLACKLIST/WHITELIST selector changes
        # that can turn previously denied flows into ALLOW.
        for c in changes:
            if c.get("op") != "SET" or c.get("kind") != ("%s-access-rule" % family):
                continue
            rule_name = str(c.get("name") or "").strip()
            item = c.get("item") or {}
            if not rule_name:
                continue
            if family == "ai":
                if "execution" in item:
                    row = plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name=? COLLATE NOCASE",(rule_name,)).fetchone()
                    old = v24.ai_rule_execution(row) if row is not None else None
                    new = item["execution"]
                    if old != new and item.get("enabled", bool(row["enabled"]) if row is not None else True):
                        add("WARNING: Review AI Access execution accounts and actual OS authority for Rule '%s'.\nBefore: %s\nAfter: %s" %
                            (rule_name, json.dumps(old,sort_keys=True),json.dumps(new,sort_keys=True)),
                            broaden=True)
                hit = v24.ai_access_rule_update_security_impact(
                    plane,
                    rule_name,
                    source=item.get("source"),
                    destination=item.get("destination"),
                    permission=item.get("permission"),
                    paths=item.get("paths") if "paths" in item else None,
                    enabled=item.get("enabled"),
                    expires=item.get("expires"),
                )
            else:
                hit = v24.access_rule_update_security_impact(
                    plane,
                    family,
                    rule_name,
                    source=item.get("source"),
                    destination=item.get("destination"),
                    service=item.get("service"),
                    enabled=item.get("enabled"),
                    expires=item.get("expires"),
                )
            if hit and hit.get("warning"):
                text = "WARNING: %s" % hit["warning"]
                add(text, detail=hit)

    # Referenced reusable selector mutations (Object/Group value or membership)
    # can broaden enabled BLACKLIST / WHITELIST policies without changing Rules.
    for c in changes:
        op = c.get("op")
        kind = c.get("kind")
        name = str(c.get("name") or "").strip()
        item = c.get("item") or {}
        if not name or op in ("NO_CHANGE", "DELETE"):
            continue
        hit = None
        if kind == "network-object" and op in ("UPDATE", "SET"):
            hit = v24.referenced_selector_mutation_security_impact(
                plane,
                kind="network-object",
                name=name,
                value=item.get("value"),
                type=item.get("type"),
            )
        elif kind == "network-group" and op == "SET":
            hit = v24.referenced_selector_mutation_security_impact(
                plane,
                kind="network-group",
                name=name,
                members=list(item.get("members") or []),
            )
        elif kind == "service-object" and op in ("UPDATE", "SET"):
            port = item.get("port")
            hit = v24.referenced_selector_mutation_security_impact(
                plane,
                kind="service-object",
                name=name,
                type=item.get("type"),
                port=int(port) if port is not None else None,
            )
            refs = v24.service_object_references(plane, name)
            affected = sorted({r["name"] for r in refs if r.get("kind") == "remote-service"})
            old = v24.get_service_object(plane, name)
            if affected and old is not None and port is not None and int(old["port"]) != int(port):
                add("WARNING: Service Object '%s' port changes from %s to %s for Remote Service(s): %s." %
                    (name, old["port"], port, ", ".join(affected)), broaden=True)
        elif kind == "service-group" and op == "SET":
            hit = v24.referenced_selector_mutation_security_impact(
                plane,
                kind="service-group",
                name=name,
                members=list(item.get("members") or []),
            )
        elif kind == "permission-object" and op == "SET":
            hit = v24.referenced_selector_mutation_security_impact(
                plane,
                kind="permission-object",
                name=name,
                permissions=list(item.get("permissions") or []),
            )
        elif kind == "permission-group" and op == "SET":
            hit = v24.referenced_selector_mutation_security_impact(
                plane,
                kind="permission-group",
                name=name,
                members=list(item.get("members") or []),
            )
        if hit and hit.get("warning"):
            text = "WARNING: %s" % hit["warning"]
            add(text, detail=hit)

    # Indirect broadening: deleting Permission Object/Group still referenced by
    # enabled AI BLACKLIST rules (and those rules are not deleted in this plan).
    deleting_ai_rules = {
        str(c.get("name") or "").lower()
        for c in changes
        if c.get("op") == "DELETE" and c.get("kind") == "ai-access-rule"
    }
    pol_ai = v24.get_access_policy(plane, "ai")
    if (
        str(pol_ai.get("mode") or "").lower() == "blacklist"
        and str(pol_ai.get("enforcement") or "enabled").lower() == "enabled"
    ):
        for c in changes:
            if c.get("op") != "DELETE":
                continue
            kind = c.get("kind")
            name = str(c.get("name") or "").strip()
            if not name:
                continue
            refs: list[dict] = []
            if kind == "permission-object":
                refs = v24.permission_object_references(plane, name)
            elif kind == "permission-group":
                refs = v24.permission_group_references(plane, name)
            elif kind == "ai-identity":
                refs = v24.ai_identity_references(plane, name)
            else:
                continue
            live = [
                r
                for r in refs
                if r.get("kind") == "ai-access"
                and str(r.get("name") or "").lower() not in deleting_ai_rules
            ]
            if not live:
                continue
            # Only warn when at least one remaining referenced rule is enabled BLACKLIST
            blocking_left = False
            for r in live:
                row = plane.conn.execute(
                    "SELECT enabled FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
                    (r.get("name"),),
                ).fetchone()
                if row and bool(row["enabled"]):
                    blocking_left = True
                    break
            if blocking_left:
                add(
                    "WARNING: This change broadens AI Access by deleting '%s' while enabled "
                    "BLACKLIST Rule(s) still reference it.\nReferences:\n%s"
                    % (name, "\n".join("  %s" % r["display"] for r in live)), broaden=True,
                )
    return impact, structured


@dataclass
class V24Plan:
    context: str
    changes: list[dict] = field(default_factory=list)
    no_change: bool = False
    security_impact: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)
    base_revision: Optional[int] = None
    current_revision: Optional[int] = None
    source_text: str = ""
    structured_security_impact: list[dict] = field(default_factory=list)
    allow_legacy_hostname_restore: bool = False
    rollback_web_baseline: Optional[tuple[str, dict]] = None

    @property
    def mutating_changes(self) -> list[dict]:
        return [c for c in self.changes if c.get("op") != "NO_CHANGE"]


_APPLY_CREATE_ORDER = {
    "network-object": 10,
    "network-group": 20,
    "service-object": 30,
    "service-group": 40,
    "permission-object": 50,
    "permission-group": 60,
    "remote-access": 70,
    "internet-access": 70,
    "ai-access": 70,
    "remote-access-rule": 80,
    "internet-access-rule": 80,
    "ai-access-rule": 80,
    "remote-service": 90,
    "pending-web-publication": 90,
}
_APPLY_DELETE_ORDER = {
    "remote-service": 10,
    "pending-web-publication": 10,
    "remote-access-rule": 20,
    "internet-access-rule": 20,
    "ai-access-rule": 20,
    "remote-access": 30,
    "internet-access": 30,
    "ai-access": 30,
    "permission-group": 40,
    "permission-object": 50,
    "service-group": 60,
    "service-object": 70,
    "network-group": 80,
    "network-object": 90,
}


def _ordered_v24_changes(changes: Iterable[dict]) -> list[dict]:
    """Return the exact dependency order used by dry-run and real Apply.

    Rules and services go first and objects and groups last: what still uses one
    may be changed to another in the same Bundle. Only a name that is used again
    for something else has to be free before.
    """
    items = list(changes)
    deletes = [c for c in items if c.get("op") in ("DELETE", "RESET")]
    deletes.sort(key=lambda c: _APPLY_DELETE_ORDER.get(c.get("kind"), 100))
    others = [c for c in items if c.get("op") not in ("DELETE", "RESET")]
    others.sort(key=lambda c: _APPLY_CREATE_ORDER.get(c.get("kind"), 100))
    reused = {str(c.get("name") or "").lower() for c in others}
    late = [c for c in deletes if _APPLY_DELETE_ORDER.get(c.get("kind"), 0) >= _APPLY_DELETE_ORDER["permission-group"]
            and str(c.get("name") or "").lower() not in reused]
    return [c for c in deletes if c not in late] + others + late


def _refresh_agent_bundle_catalog(plane: ControlPlane) -> None:
    import drlink_mgmt_sync as mgmt
    if not mgmt.use_live_mgmt_path(plane.root) or not v24.detect_server_reachable(plane, plane.root):
        return
    try:
        v24.sync_agent_catalog_from_server(plane, root=plane.root)
    except mgmt.MgmtUnavailableError:
        # Offline planning retains its existing strict dependency checks. A
        # signature/integrity or other policy error is never swallowed here.
        return


def _validate_plan_applyability(
    plane: ControlPlane, changes: Iterable[dict], *, agent: bool = False
) -> None:
    """Dry-run local dependencies using the same CRUD/order as real Apply.

    Planning callers validate on an in-memory snapshot, including writable CLI
    connections. Only Apply callers already holding a transaction validate on
    that transaction and use a savepoint.
    Validation runs inside a SQLite savepoint with batch mode enabled, so the
    exact authoritative CRUD dependency checks execute but every mutation is
    rolled back and no revision/audit/runtime activation is produced. This
    keeps test/diff/apply dependency semantics aligned.
    """
    ordered = _ordered_v24_changes(changes)
    if not ordered:
        return

    if getattr(plane, "_read_only", False) or not plane.conn.in_transaction:
        scratch = sqlite3.connect(":memory:", isolation_level=None)
        scratch.row_factory = sqlite3.Row
        try:
            plane.conn.backup(scratch)
            scratch.execute("PRAGMA foreign_keys = ON")
            preview = ControlPlane(plane.root, conn=scratch)
            if agent:
                _refresh_agent_bundle_catalog(preview)
            scratch.execute("BEGIN IMMEDIATE")
            _validate_plan_applyability(preview, ordered, agent=agent)
        finally:
            scratch.close()
        return

    savepoint = "drlink_bundle_applyability"
    plane.conn.execute("SAVEPOINT %s" % savepoint)
    # This function owns the enclosing savepoint and rolls it back below;
    # batch mode here only defers revisions/activation into that caller scope.
    with plane.batch(isolated=True, transactional=False):
        try:
            for change in ordered:
                _apply_one(plane, change, server_reachable_override=False if agent else None,
                           local_validation=agent)
                if agent and change.get('kind') == 'remote-service' and change.get('op') == 'DELETE':
                    # Preview models the final desired local state, without RPC.
                    # Offline deletion tombstones belong to execution/reconnect,
                    # and must not falsely conflict with an online replacement.
                    plane.conn.execute(
                        'DELETE FROM agent_remote_services WHERE name = ? COLLATE NOCASE AND delete_pending = 1',
                        (change.get('name'),))
        except ControlPlaneError as exc:
            if agent:
                raise BundleError(str(exc)) from exc
            raise
        finally:
            # _apply_one() uses batch-aware control-plane mutations for local
            # Bundle resources, so the savepoint remains valid on ordinary
            # validation failures. Be defensive if an unexpected path ended the
            # transaction.
            if plane.conn.in_transaction:
                try:
                    plane.conn.execute("ROLLBACK TO SAVEPOINT %s" % savepoint)
                finally:
                    plane.conn.execute("RELEASE SAVEPOINT %s" % savepoint)


def _strip_end_terminator(text: str) -> str:
    lines = text.replace("\r\n", "\n").split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    if lines and lines[-1].strip() == ":end":
        lines = lines[:-1]
    return "\n".join(lines)


def _reject_markdown_prose(text: str) -> None:
    stripped = text.lstrip()
    if not stripped:
        raise BundleError(
            "ERROR:\nConfiguration input is not valid ConfigurationBundle YAML.\n\n"
            "No changes were applied."
        )
    # A comment in front is ordinary YAML. A Markdown title looks the same; what follows it does not.
    while stripped.startswith("#"):
        stripped = stripped.partition("\n")[2].lstrip()
    if stripped.startswith("```") or stripped.lower().startswith("here"):
        raise BundleError(
            "ERROR:\nConfiguration input is not valid ConfigurationBundle YAML.\n\n"
            "Unexpected content before the Bundle.\n\n"
            "No changes were applied."
        )
    # Disallow leading prose paragraphs before configurationBundle/apiVersion
    first = stripped.split("\n", 1)[0].strip()
    if not (
        first.startswith("configurationBundle:")
        or first.startswith("apiVersion:")
        or first.startswith("---")
    ):
        # Allow YAML starting with a comment
        if not first.startswith("#"):
            raise BundleError(
                "ERROR:\nConfiguration input is not valid ConfigurationBundle YAML.\n\n"
                "Unexpected content before the Bundle.\n\n"
                "No changes were applied."
            )


def parse_v24_bundle(raw_text: str, *, own: bool = False) -> dict:
    """``own``: written by this Server itself, as a snapshot or an export. It can be as large as its configuration."""
    if not own:
        check_bundle_size(raw_text)
    text = _strip_end_terminator(raw_text)
    _reject_markdown_prose(text)
    yaml = _yaml()
    try:
        data = _load_yaml_reject_duplicate_keys(text)
    except yaml.YAMLError as exc:
        raise BundleError(
            "ERROR:\nConfiguration input is not valid ConfigurationBundle YAML.\n\n"
            "%s\n\nNo changes were applied." % _public_yaml_error_detail(exc)
        ) from None
    if not isinstance(data, dict):
        raise BundleError(
            "ERROR:\nConfiguration input is not valid ConfigurationBundle YAML.\n\n"
            "No changes were applied."
        )
    if "configurationBundle" in data:
        if set(data) != {"configurationBundle"}:
            raise BundleError(
                "ERROR:\nConfigurationBundle must contain only the top-level key configurationBundle.\n\n"
                "Remove legacy apiVersion/kind or other unexpected top-level keys.\n\n"
                "No changes were applied."
            )
        body = data["configurationBundle"]
        if not isinstance(body, dict):
            raise BundleError("configurationBundle must be a mapping")
        context = str(body.get("context") or "").strip().lower()
        if context not in ("server", "agent"):
            raise BundleError(
                "ERROR:\nconfigurationBundle.context must be 'server' or 'agent'.\n\n"
                "No changes were applied."
            )
        return {"context": context, "body": body, "format": "v24"}
    # Recognize the retired envelope only to return an explicit rejection.
    if data.get("kind") == "ConfigurationBundle":
        raise BundleError(
            "ERROR:\nLegacy ConfigurationBundle apiVersion/kind form is not the canonical v2.4 schema.\n\n"
            "Use:\nconfigurationBundle:\n  context: server|agent\n  ...\n\n"
            "No changes were applied."
        )
    raise BundleError(
        "ERROR:\nConfiguration input is not valid ConfigurationBundle YAML.\n\n"
        "Expected top-level key: configurationBundle\n\n"
        "No changes were applied."
    )


def _absent_and_present_fields(item: dict, *, identity_fields=()) -> None:
    _check_state_value(item, "Resource '%s'" % item.get("name", "?"))
    if str(item.get("state") or "").strip().lower() != "absent":
        return
    extras = set(item) - {"name", "state", *identity_fields}
    if extras:
        raise BundleError(
            "ERROR:\nResource '%s' declares state: absent and present-state fields.\n\n"
            "No changes were applied." % item.get("name", "?")
        )


def prepare_v24_plan(
    plane: ControlPlane,
    raw_text: str,
    *,
    role: Optional[str] = None,
    allow_legacy_hostname_restore: bool = False,
    rollback_web_baseline: Optional[tuple[str, dict]] = None,
    own: bool = False,
) -> V24Plan:
    parsed = parse_v24_bundle(raw_text, own=own)
    context = parsed["context"]
    body = parsed["body"]
    _validate_bundle_shape(body)
    role = role or v24.detect_cli_role(plane.root)
    if context == "server" and role == "agent":
        raise BundleError(
            "ERROR:\nConfigurationBundle context is 'server' but this CLI is Agent Host.\n\n"
            "No changes were applied."
        )
    if context == "agent" and role == "server":
        raise BundleError(
            "ERROR:\nConfigurationBundle context is 'agent' but this CLI is DRLink Server.\n\n"
            "No changes were applied."
        )
    if context == "server":
        bad = [
            k
            for k in body.keys()
            if k not in SERVER_SECTIONS and k not in ("context", "sourceRevision")
        ]
        if "remoteServices" in body:
            raise BundleError(
                "ERROR:\nServer ConfigurationBundle cannot contain remoteServices.\n\n"
                "No changes were applied."
            )
        if bad:
            _bundle_error("Unknown Server Bundle sections: %s" % ", ".join(sorted(bad)))
    else:
        bad = [
            k
            for k in body.keys()
            if k not in AGENT_SECTIONS and k not in ("context", "sourceRevision")
        ]
        for section in SERVER_SECTIONS:
            if section in body:
                raise BundleError(
                    "ERROR:\nAgent ConfigurationBundle cannot contain Server section '%s'.\n\n"
                    "No changes were applied." % section
                )
        if bad:
            _bundle_error("Unknown Agent Bundle sections: %s" % ", ".join(sorted(bad)))

    # Reject repeated public selectors before diffing. Otherwise two SETs for
    # one name silently turn a conflicting declaration into last-write-wins.
    named_sections = SERVER_SECTIONS if context == "server" else AGENT_SECTIONS
    for key in named_sections:
        section = body.get(key)
        entries = section.get("rules") if isinstance(section, dict) else section
        if not isinstance(entries, list):
            continue
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = str(entry["name"]).strip().lower()
            if name in seen:
                _bundle_error("Duplicate public selector '%s' in %s. Declare each name once." % (entry["name"], key))
            seen.add(name)

    source_revision = body.get("sourceRevision")
    if source_revision is None or source_revision == "":
        base_revision = int(plane.current_revision())
    else:
        # YAML floats must never be truncated into a revision. Keep quoted
        # integer compatibility, but reject booleans (an int subclass) and
        # all other YAML types before conversion.
        if isinstance(source_revision, bool) or not isinstance(source_revision, (int, str)):
            _bundle_error("configurationBundle.sourceRevision must be a non-negative integer.")
        try:
            base_revision = int(source_revision)
        except (TypeError, ValueError) as exc:
            raise BundleError(
                "ERROR:\nconfigurationBundle.sourceRevision must be a non-negative integer.\n\n"
                "No changes were applied."
            ) from exc
        if base_revision < 0:
            _bundle_error("configurationBundle.sourceRevision must be a non-negative integer.")

    changes: list[dict] = []
    validated_body: dict[str, Any] = {"context": context}

    if context == "server":
        nos = [
            _validate_network_object_item(
                _materialize_existing_server_resource_patch(plane, "networkObjects", i)
            )
            for i in (body.get("networkObjects") or [])
        ]
        ngs = [
            _validate_group_item(
                _materialize_existing_server_resource_patch(plane, "networkGroups", i),
                kind="Network Group",
                keys=NETWORK_GROUP_KEYS,
            )
            for i in (body.get("networkGroups") or [])
        ]
        sos = [
            _validate_service_object_item(
                _materialize_existing_server_resource_patch(plane, "serviceObjects", i)
            )
            for i in (body.get("serviceObjects") or [])
        ]
        sgs = [
            _validate_group_item(
                _materialize_existing_server_resource_patch(plane, "serviceGroups", i),
                kind="Service Group",
                keys=SERVICE_GROUP_KEYS,
            )
            for i in (body.get("serviceGroups") or [])
        ]
        pos = []
        for raw in body.get("permissionObjects") or []:
            item = _materialize_existing_server_resource_patch(
                plane, "permissionObjects", raw
            )
            _reject_unknown_keys(item, PERMISSION_OBJECT_KEYS, "Permission Object '%s'" % item.get("name", "?"))
            _absent_and_present_fields(item)
            name = _require_name(item, "Permission Object")
            if str(item.get("state") or "").lower() == "absent":
                pos.append({"name": name, "state": "absent"})
            else:
                perms = _normalize_member_list(item.get("permissions"), "Permission Object '%s'" % name)
                pos.append({"name": name, "permissions": perms})
        pgs = [
            _validate_group_item(
                _materialize_existing_server_resource_patch(plane, "permissionGroups", i),
                kind="Permission Group",
                keys=PERMISSION_GROUP_KEYS,
            )
            for i in (body.get("permissionGroups") or [])
        ]
        validated_body["networkObjects"] = nos
        validated_body["networkGroups"] = ngs
        validated_body["serviceObjects"] = sos
        validated_body["serviceGroups"] = sgs
        validated_body["permissionObjects"] = pos
        validated_body["permissionGroups"] = pgs

        # Build the post-Bundle catalog, not "DB union desired". A same-Bundle
        # state: absent must be removed before dependency validation.
        no_names = _effective_public_name_set(
            (r["name"] for r in plane.conn.execute("SELECT name FROM objects")), nos
        )
        ng_names = _effective_public_name_set(
            (r["name"] for r in plane.conn.execute("SELECT name FROM object_groups")), ngs
        )
        so_names = _effective_public_name_set(
            (r["name"] for r in plane.conn.execute("SELECT name FROM service_objects")), sos
        )
        sg_names = _effective_public_name_set(
            (r["name"] for r in plane.conn.execute("SELECT name FROM service_groups")), sgs
        )
        po_names = _effective_public_name_set(
            (r["name"] for r in plane.conn.execute("SELECT name FROM permission_objects")), pos
        )
        pg_names = _effective_public_name_set(
            (r["name"] for r in plane.conn.execute("SELECT name FROM permission_groups")), pgs
        )

        _validate_bundle_group_members(
            ngs,
            available_members=no_names,
            group_kind="Network Group",
            member_kind="Network Object",
        )
        _validate_bundle_group_members(
            sgs,
            available_members=so_names,
            group_kind="Service Group",
            member_kind="Service Object",
        )
        _validate_bundle_group_members(
            pgs,
            available_members=po_names,
            group_kind="Permission Group",
            member_kind="Permission Object",
        )

        # Fail closed on Object/Group public-name collisions that Bundle would create
        # or retain after apply (case-insensitive).
        _reject_cross_kind_public_name_overlap(
            _effective_public_name_set(
                (r["name"] for r in plane.conn.execute("SELECT name FROM objects")),
                nos,
            ),
            _effective_public_name_set(
                (r["name"] for r in plane.conn.execute("SELECT name FROM object_groups")),
                ngs,
            ),
            object_kind="Network Object",
            group_kind="Network Group",
        )
        _reject_cross_kind_public_name_overlap(
            _effective_public_name_set(
                (r["name"] for r in plane.conn.execute("SELECT name FROM service_objects")),
                sos,
            ),
            _effective_public_name_set(
                (r["name"] for r in plane.conn.execute("SELECT name FROM service_groups")),
                sgs,
            ),
            object_kind="Service Object",
            group_kind="Service Group",
        )
        _reject_cross_kind_public_name_overlap(
            _effective_public_name_set(
                (r["name"] for r in plane.conn.execute("SELECT name FROM permission_objects")),
                pos,
            ),
            _effective_public_name_set(
                (r["name"] for r in plane.conn.execute("SELECT name FROM permission_groups")),
                pgs,
            ),
            object_kind="Permission Object",
            group_kind="Permission Group",
        )

        for item in nos:
            name = item["name"]
            if item.get("state") == "absent":
                changes.append({"op": "DELETE" if plane.get_object(name) else "NO_CHANGE", "kind": "network-object", "name": name, "item": item})
                continue
            existing = plane.get_object(name)
            store_type = v24.NETWORK_STORE.get(str(item.get("type") or "").lower())
            same_value = False
            if existing and store_type and existing["type"] == store_type:
                try:
                    from drlink_control_plane import normalize_object_value
                    wanted_value = normalize_object_value(existing["type"], item.get("value"))
                    same_value = plane._object_values(existing["id"])[:1] == [wanted_value]
                except ControlPlaneError:
                    same_value = False
            if same_value:
                changes.append({"op": "NO_CHANGE", "kind": "network-object", "name": name})
            else:
                before = None
                if existing:
                    values = plane._object_values(existing["id"])
                    before = {"type": existing["type"], "value": values[0] if values else None}
                changes.append(
                    {
                        "op": "CREATE" if not existing else "UPDATE",
                        "kind": "network-object",
                        "name": name,
                        "item": item,
                        "before": before,
                        "after": {"type": store_type, "value": item.get("value")},
                    }
                )
        for item in ngs:
            name = item["name"]
            if item.get("state") == "absent":
                changes.append({"op": "DELETE" if plane.get_object_group(name) else "NO_CHANGE", "kind": "network-group", "name": name, "item": item})
                continue
            existing = plane.get_object_group(name)
            if existing:
                members = [m["name"] for m in plane._expand_group_members(existing["id"], set())]
                if _group_members_equal(members, item.get("members") or []):
                    changes.append({"op": "NO_CHANGE", "kind": "network-group", "name": name})
                    continue
            changes.append({"op": "SET", "new": not existing, "kind": "network-group", "name": name, "item": item,
                            "before": members if existing else None, "after": list(item.get("members") or [])})
        for item in sos:
            name = item["name"]
            existing = v24.get_service_object(plane, name)
            if item.get("state") == "absent":
                changes.append({"op": "DELETE" if v24.get_service_object(plane, name) else "NO_CHANGE", "kind": "service-object", "name": name, "item": item})
            elif (
                existing
                and existing["type"] == str(item.get("type") or "").lower()
                and int(existing["port"]) == int(item.get("port"))
                and ("application" not in item or existing["application"] == item["application"])
            ):
                changes.append({"op": "NO_CHANGE", "kind": "service-object", "name": name})
            else:
                changes.append(
                    {
                        "op": "CREATE" if not existing else "UPDATE",
                        "kind": "service-object",
                        "name": name,
                        "item": item,
                        "before": {"type": existing["type"], "port": existing["port"], "application": existing["application"]} if existing else None,
                        "after": {"type": item.get("type"), "port": item.get("port"), "application": item.get("application")},
                    }
                )
        for item in sgs:
            name = item["name"]
            if item.get("state") == "absent":
                changes.append({"op": "DELETE" if v24.get_service_group(plane, name) else "NO_CHANGE", "kind": "service-group", "name": name, "item": item})
                continue
            existing = v24.get_service_group(plane, name)
            if existing:
                members = [
                    r["name"]
                    for r in plane.conn.execute(
                        "SELECT s.name FROM service_group_members m JOIN service_objects s ON s.id = m.service_object_id WHERE m.group_id = ?",
                        (existing["id"],),
                    )
                ]
                if _group_members_equal(members, item.get("members") or []):
                    changes.append({"op": "NO_CHANGE", "kind": "service-group", "name": name})
                    continue
            changes.append({"op": "SET", "new": not existing, "kind": "service-group", "name": name, "item": item})
        for item in pos:
            name = item["name"]
            if item.get("state") == "absent":
                changes.append({"op": "DELETE" if v24.get_permission_object(plane, name) else "NO_CHANGE", "kind": "permission-object", "name": name, "item": item})
                continue
            existing = v24.get_permission_object(plane, name)
            if existing:
                perms = [
                    r["permission"]
                    for r in plane.conn.execute(
                        "SELECT permission FROM permission_object_members WHERE permission_object_id = ?",
                        (existing["id"],),
                    )
                ]
                if _group_members_equal(perms, item.get("permissions") or []):
                    changes.append({"op": "NO_CHANGE", "kind": "permission-object", "name": name})
                    continue
            changes.append({"op": "SET", "new": not existing, "kind": "permission-object", "name": name, "item": item})
        for item in pgs:
            name = item["name"]
            if item.get("state") == "absent":
                changes.append({"op": "DELETE" if v24.get_permission_group(plane, name) else "NO_CHANGE", "kind": "permission-group", "name": name, "item": item})
                continue
            existing = v24.get_permission_group(plane, name)
            if existing:
                members = [
                    r["name"]
                    for r in plane.conn.execute(
                        "SELECT p.name FROM permission_group_members m JOIN permission_objects p ON p.id = m.permission_object_id WHERE m.group_id = ?",
                        (existing["id"],),
                    )
                ]
                if _group_members_equal(members, item.get("members") or []):
                    changes.append({"op": "NO_CHANGE", "kind": "permission-group", "name": name})
                    continue
            changes.append({"op": "SET", "new": not existing, "kind": "permission-group", "name": name, "item": item})

        for family, key in (
            ("remote", "remoteAccess"),
            ("internet", "internetAccess"),
            ("ai", "aiAccess"),
        ):
            if key not in body or body.get(key) is None:
                continue
            raw_section = body.get(key)
            if isinstance(raw_section, dict) and isinstance(raw_section.get("rules"), list):
                raw_section = dict(raw_section)
                if not allow_legacy_hostname_restore:
                    for rule in raw_section["rules"]:
                        # Only a rollback takes a binding away; a file that does it by accident widens who may be used.
                        if isinstance(rule, dict) and "execution" in rule and rule["execution"] is None:
                            _bundle_error("Rule '%s': execution must be a binding. Leave it out to keep the present one."
                                          % rule.get("name"))
                raw_section["rules"] = [
                    _materialize_existing_access_rule_patch(plane, family, rule)
                    for rule in raw_section["rules"]
                ]
            section = _validate_access_section(raw_section, key=key, family=family)
            validated_body[key] = section
            if section.get("state") == "absent":
                table, where = ("ai_policy_rules", "") if family == "ai" else ("policy_rules", " WHERE plane = '%s'" % family)
                present = v24.get_access_policy(plane, family)
                if (present["mode"] is None and str(present["enforcement"]) == "enabled"
                        and not plane.conn.execute("SELECT 1 FROM %s%s" % (table, where)).fetchone()):
                    changes.append({"op": "NO_CHANGE", "kind": "%s-access" % family, "name": "policy"})
                    continue
                changes.append({"op": "RESET", "kind": "%s-access" % family, "name": "policy", "item": section})
                continue
            mode = section.get("mode")
            enforcement = section.get("enforcement")
            rules = section.get("rules")
            present = v24.get_access_policy(plane, family)
            if (enforcement is not None and mode is None and present["mode"] is None
                    and family != "remote"):
                _bundle_error("%s.enforcement needs a policy, and none is configured yet.\n\nAdd %s.mode." % (key, key))
            # Only a rollback goes back to another mode: the policy starts anew with what the revision had.
            replaced = bool(allow_legacy_hostname_restore and mode and present["mode"]
                            and str(mode).lower() != str(present["mode"]).lower())
            if replaced:
                changes.append({"op": "RESET", "kind": "%s-access" % family, "name": "policy", "item": section})
            if mode is not None or enforcement is not None:
                changes.append(
                    {
                        "op": "CONFIGURE",
                        "kind": "%s-access" % family,
                        "name": "policy",
                        "mode": mode,
                        "enforcement": enforcement,
                        "before_mode": present.get("mode"),
                        "before_enforcement": present.get("enforcement"),
                    }
                )
            if rules is not None:
                for rule in rules:
                    # Reference validation against bundle + DB (declaration-order independent)
                    if rule.get("state") != "absent":
                        if family == "ai":
                            # source is AI Identity — must exist in DB (identities are not bundle resources)
                            if not plane.get_principal(rule["source"]):
                                _bundle_error(
                                    "Required AI Identity '%s' does not exist.\n\n"
                                    "Create the AI Identity before applying the Rule." % rule["source"]
                                )
                            dest = rule["destination"]
                            if dest.startswith(v24.MANAGED_HOST_GROUP_PREFIX):
                                rule["destination"] = v24.MANAGED_HOST_GROUP_PREFIX + v24.resolve_managed_host_group_target(plane, dest)
                            elif (dest not in (v24.SERVER_SELF_TARGET, v24.TRUSTED_MANAGED_HOSTS_TARGET)
                                    and dest.lower() not in no_names and dest.lower() not in ng_names):
                                client = None
                                try:
                                    client = plane.get_client(dest)
                                except Exception:
                                    client = None
                                if client is None:
                                    _bundle_error(
                                        "Required Network Object '%s' does not exist.\n\n"
                                        "Create it in the same ConfigurationBundle\n"
                                        "or create it before applying the Rule." % dest
                                    )
                            perm = rule["permission"]
                            if perm.lower() not in po_names and perm.lower() not in pg_names:
                                _bundle_error(
                                    "Required Permission Object '%s' does not exist.\n\n"
                                    "Create it in the same ConfigurationBundle\n"
                                    "or create it before applying the Rule." % perm
                                )
                        else:
                            src = rule["source"]
                            dst = rule["destination"]
                            svc = rule["service"]
                            if src.lower() not in no_names and src.lower() not in ng_names:
                                _bundle_error(
                                    "Required Network Object '%s' does not exist.\n\n"
                                    "Create it in the same ConfigurationBundle\n"
                                    "or create it before applying the Rule." % src
                                )
                            if dst.lower() not in no_names and dst.lower() not in ng_names:
                                _bundle_error(
                                    "Required Network Object '%s' does not exist.\n\n"
                                    "Create it in the same ConfigurationBundle\n"
                                    "or create it before applying the Rule." % dst
                                )
                            if svc.lower() not in so_names and svc.lower() not in sg_names:
                                _bundle_error(
                                    "Required Service Object '%s' does not exist.\n\n"
                                    "Create it in the same ConfigurationBundle\n"
                                    "or create it before applying the Rule." % svc
                                )
                    if rule.get("state") == "absent":
                        stored = (plane.conn.execute("SELECT 1 FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
                                                     (rule.get("name"),)).fetchone()
                                  if family == "ai" else plane._get_rule(family, rule.get("name")))
                        changes.append(
                            {"op": "DELETE" if stored and not replaced else "NO_CHANGE",
                             "kind": "%s-access-rule" % family, "name": rule.get("name"), "item": rule}
                        )
                    else:
                        if family == "ai":
                            existing_rule = plane.conn.execute(
                                "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
                                (rule.get("name"),),
                            ).fetchone()
                        else:
                            existing_rule = plane._get_rule(family, rule.get("name"))
                        existing_enabled = (
                            bool(existing_rule["enabled"]) if existing_rule is not None else None
                        )
                        _materialize_enabled(rule, existing_enabled)
                        if existing_rule and not replaced and _rule_matches_desired(plane, family, existing_rule, rule):
                            changes.append(
                                {"op": "NO_CHANGE", "kind": "%s-access-rule" % family, "name": rule.get("name")}
                            )
                        else:
                            changes.append(
                                {
                                    "op": "SET",
                                    "new": existing_rule is None or replaced,
                                    "kind": "%s-access-rule" % family,
                                    "name": rule.get("name"),
                                    "item": rule,
                                    "mode": mode,
                                }
                            )
            pol = v24.get_access_policy(plane, family)
            want_mode = str(mode).lower() if mode is not None else None
            want_enforcement = str(enforcement).lower() if enforcement is not None else None
            mode_same = want_mode is None or pol["mode"] == want_mode
            enf_same = want_enforcement is None or pol["enforcement"] == want_enforcement
            if mode_same and enf_same:
                for c in changes:
                    if c.get("kind") == "%s-access" % family and c.get("op") == "CONFIGURE":
                        c["op"] = "NO_CHANGE"
    else:
        entries = body.get("remoteServices") or []
        catalog, pending, cached = _pending_web_bundle_catalog(plane, entries)
        if rollback_web_baseline is not None:
            catalog,pending=_assert_rollback_web_inventory(plane,rollback_web_baseline,catalog=catalog)
        rss = []
        web_changes = []
        for raw_item in entries:
            raw_item = _require_mapping(raw_item, "remoteServices entry")
            key = str(raw_item.get("name") or "").strip().casefold()
            current = pending.get(key)
            explicit = raw_item.get("publication") == "fqdn" or bool(set(raw_item) & (WEB_SERVICE_KEYS - REMOTE_SERVICE_KEYS))
            if not current and not explicit and key not in cached and _new_web_fqdn_first_item(plane, raw_item, catalog):
                explicit = True  # FQDN-first for a new Web service; an explicit publication keeps its meaning
            if current or explicit:
                if current and not explicit and key not in cached and str(raw_item.get("state") or "").lower() != "absent":
                    _bundle_error("Remote Service '%s' has a pending FQDN not previously observed; explicitly select publication: fqdn or synchronize and review" % raw_item.get("name"))
                if catalog is None:
                    _bundle_error("Cannot review pending FQDN without authenticated Server catalog")
                change = _prepare_pending_web_change(plane, raw_item, current, catalog)
                web_changes.append(change)
                continue
            if key in cached:
                _bundle_error("Observed pending FQDN no longer exists on Server; synchronize and review before applying a legacy port Bundle")
            rss.append(_validate_remote_service_item(_materialize_existing_remote_service_patch(plane, raw_item)))
        validated_body["remoteServices"] = rss + [c["item"] for c in web_changes]
        changes.extend(web_changes)
        identity = v24.load_agent_identity(plane.root)
        host_name = identity.get("hostname") or identity.get("label") or "this-host"
        for item in rss:
            name = item["name"]
            if item.get("state") == "absent":
                existing = plane.conn.execute(
                    "SELECT delete_pending FROM agent_remote_services "
                    "WHERE name = ? COLLATE NOCASE", (name,),
                ).fetchone()
                # Absence is desired state, unlike a direct unset command.
                # An offline tombstone already expresses that intent and must
                # survive unchanged until synchronization releases the Server
                # publication. Reapplying must not delete/recreate the queue.
                absent = existing is None or bool(existing["delete_pending"])
                changes.append({
                    "op": "NO_CHANGE" if absent else "DELETE",
                    "kind": "remote-service", "name": name, "item": item,
                })
                continue
            existing = plane.conn.execute(
                "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE AND delete_pending = 0",
                (name,),
            ).fetchone()
            existing_enabled = bool(existing["enabled"]) if existing is not None else None
            _materialize_enabled(item, existing_enabled)
            if existing:
                dest = item["destination"]
                if dest.lower() in ("this-host", "this_host", "self"):
                    dest_norm = host_name
                else:
                    dest_norm = dest
                same = (
                    str(existing["destination"]).lower() == dest_norm.lower()
                    and str(existing["service_object"]).lower() == str(item["service"]).lower()
                    and bool(existing["enabled"]) == bool(item["enabled"])
                    and (
                        "publicHostname" not in item
                        or str(existing["public_hostname"] or "")
                        == str(item.get("publicHostname") or "")
                    )
                )
                if same:
                    changes.append({"op": "NO_CHANGE", "kind": "remote-service", "name": name})
                    continue
            if "publicHostname" in item:
                from frp_hostname import normalize_public_hostname_change, preserve_stored_public_hostname
                try:
                    hostname = normalize_public_hostname_change(
                        existing["public_hostname"] if existing is not None else None,
                        item["publicHostname"],
                    )
                except (TypeError, ValueError) as exc:
                    if not allow_legacy_hostname_restore:
                        _bundle_error("Remote Service '%s': %s" % (name, exc))
                    hostname = preserve_stored_public_hostname(item["publicHostname"])
                item = dict(item)
                item["publicHostname"] = hostname
            changes.append({
                "op": "SET", "new": existing is None, "kind": "remote-service", "name": name, "item": item,
                "allow_legacy_hostname_restore": allow_legacy_hostname_restore,
            })

    mutating = [c for c in changes if c.get("op") != "NO_CHANGE"]
    if not allow_legacy_hostname_restore:
        freed = {(c["kind"], str(c["name"]).casefold()) for c in mutating if c["op"] == "DELETE"}
        for c in mutating:
            resource = c["kind"][:-len("-rule")] if c["kind"].endswith("-access-rule") else c["kind"]
            if c["op"] != "DELETE" and resource in v24.NAME_TABLES and c["name"] != "policy" \
                    and (c["kind"], str(c["name"]).casefold()) not in freed:
                v24.refuse_name_in_other_case(plane, resource, str(c["name"]))
    if context == "agent" and (rollback_web_baseline is not None
            or any(c["kind"]=="pending-web-publication" for c in changes)):
        for c in mutating:
            if c["kind"]=="remote-service":
                c["port_review"]=_prepare_mixed_port_review(plane,c,catalog)
    if mutating:
        _validate_plan_applyability(plane, mutating, agent=context == "agent")
    impact, structured = _security_impact_for_plan(plane, context, validated_body, changes)
    return V24Plan(
        context=context,
        changes=changes,
        no_change=not mutating,
        security_impact=impact,
        structured_security_impact=structured,
        raw=validated_body,
        base_revision=base_revision,
        current_revision=int(plane.current_revision()),
        source_text=str(raw_text or ""),
        allow_legacy_hostname_restore=allow_legacy_hostname_restore,
        rollback_web_baseline=rollback_web_baseline,
    )


def format_v24_plan(plan: V24Plan) -> str:
    lines = ["VALID", ""]
    # Syntax-valid does not mean the snapshot is current or safe to apply.
    # The apply path already rejects stale sourceRevision atomically; surface
    # the same mismatch to users during read-only test/diff review.
    stale = (plan.base_revision is not None and plan.current_revision is not None
             and int(plan.base_revision) != int(plan.current_revision))
    lines.append("Review result: VALID (syntax and schema only; not a promise that it can be applied)")
    if stale and not plan.no_change:
        lines.append("Applicable   : NO - not applicable: export the latest configuration again")
    elif stale:
        lines.append("Applicable   : YES - the configuration changed, but a verified NO CHANGE is still allowed")
    else:
        lines.append("Applicable   : YES - base revision matches the current configuration")
    lines.append("")
    if stale:
        lines.extend([
            "WARNING: STALE_CONFIGURATION_REVISION",
            "Base revision: %s" % plan.base_revision,
            "Current revision: %s" % plan.current_revision,
            ("Apply will recheck authoritative state under the write lock. "
             "A verified NO CHANGE is allowed; any mutation is rejected."
             if plan.no_change else
             "Apply will reject this stale snapshot. Re-export/review the Bundle."),
            "",
        ])
    lines.append("Planned changes:")
    if plan.no_change:
        lines.append("  NO CHANGE")
    else:
        for c in plan.mutating_changes:
            op = c["op"] if c["op"] != "SET" or "new" not in c else "CREATE" if c["new"] else "UPDATE"
            lines.append("  %s %s %s" % (op, c["kind"], c.get("name") or ""))
            if c.get("before") is not None and c.get("after") is not None:
                lines.append("    Before: %s" % json.dumps(c["before"], sort_keys=True))
                lines.append("    After:  %s" % json.dumps(c["after"], sort_keys=True))
            if c.get("kind", "").endswith("-access") and c.get("op") == "CONFIGURE":
                before_mode = c.get("before_mode") or "none"
                before_enforcement = c.get("before_enforcement") or "enabled"
                after_mode = c.get("mode") or before_mode
                after_enforcement = c.get("enforcement") or before_enforcement
                lines.append("    Before: mode=%s enforcement=%s" % (before_mode, before_enforcement))
                lines.append("    After:  mode=%s enforcement=%s" % (after_mode, after_enforcement))
            if c["kind"] == "pending-web-publication" and c["op"] == "SET":
                item = c["item"]
                lines.append("    %s %s -> %s/%s (published by hostname)" %
                             (item["publicScheme"], item.get("publicHostname", "auto"),
                              item["destination"], item["service"]))
        for c in plan.changes:
            if c.get("op") == "NO_CHANGE":
                lines.append("  NO CHANGE %s %s" % (c["kind"], c.get("name") or ""))
    if plan.security_impact:
        lines.extend(["", "Security impact:"])
        for item in plan.security_impact:
            lines.append("  %s" % item)
    lines.extend(["", "No changes were applied."])
    return "\n".join(lines) + "\n"


def _confirm_requested(confirm: bool) -> bool:
    return confirm is True or str(os.environ.get("DRLINK_CONFIRM") or "").strip().lower() in (
        "yes",
        "y",
        "1",
        "true",
    )


def aggregate_security_impacts(impacts: list[dict]) -> dict:
    """Per direction: definite True dominates unknown (None), then False.

    None is NOT False. Consumers must use requires_confirmation for admission,
    not truthiness of the nullable directional metadata. Warning text is display
    only and is never parsed to reconstruct structured decisions.
    """
    result = {}
    for key in ("access_broadened", "access_narrowed"):
        values = [item.get(key, False) for item in impacts]
        result[key] = (True if any(v is True for v in values) else
                       None if any(v is None for v in values) else False)
    result["traffic_direction_unknown"] = any(v is None for v in result.values())
    result["requires_confirmation"] = any(item.get("requires_confirmation", False) for item in impacts)
    return result


def _plan_security_impact(plan: V24Plan) -> dict:
    details = plan.structured_security_impact
    if not details and plan.security_impact:
        # Older in-memory callers may supply display text only. Fail closed,
        # without guessing directional facts from localized warning strings.
        details = [{"access_broadened": None, "access_narrowed": None,
                    "requires_confirmation": True}]
    return aggregate_security_impacts(details)


def _raise_plan_confirmation(plan: V24Plan) -> None:
    raise ConfirmationRequired(
        format_v24_plan(plan) + "\nApply these changes? [y/N]",
        _plan_security_impact(plan),
    )


def _verify_web_bundle_review(original, refreshed):
    def reviews(plan):
        return {c["name"].casefold(): (c.get("reviewed"), c.get("service_review"), c.get("prior_selector_review"), c.get("port_review"), c.get("item"), c["op"])
                for c in plan.changes if c.get("kind") == "pending-web-publication" or c.get("port_review") is not None}
    if reviews(original) != reviews(refreshed):
        raise ConcurrencyError("PUBLICATION_CONFLICT: pending FQDN review changed. No changes were applied. Re-export/review the Bundle.")


def _resolve_plan_for_apply(plane: ControlPlane, plan: V24Plan) -> V24Plan:
    """Fail closed on stale review state, then re-diff under the write lock.

    The plan's base revision is the revision the operator/AI actually reviewed.
    Never silently "freshen" that revision during apply: doing so turns an
    exported stale Bundle into a last-writer-wins overwrite.
    """
    base = getattr(plan, "base_revision", None)
    current = int(plane.current_revision())
    if base is not None and current != int(base):
        # A previously successful Bundle can advance the revision itself.
        # Replaying it is safe only when the reviewed plan was already a
        # no-op AND an authoritative re-diff under the write lock is still
        # a no-op. A stale mutating plan or any newly needed change must
        # retain the strict revision conflict (never last-writer-wins).
        source = str(getattr(plan, "source_text", "") or "")
        if plan.no_change and source.strip():
            refreshed = prepare_v24_plan(
                plane, source,
                allow_legacy_hostname_restore=plan.allow_legacy_hostname_restore,
                rollback_web_baseline=plan.rollback_web_baseline,
            )
            _verify_web_bundle_review(plan, refreshed)
            if refreshed.no_change:
                return refreshed
        raise ConcurrencyError(
            "REVISION_CONFLICT\n"
            "Base revision: %s\n"
            "Current revision: %s\n"
            "No changes were applied.\n"
            "Re-export/review the Bundle against current state."
            % (base, current)
        )
    source = str(getattr(plan, "source_text", "") or "")
    if source.strip():
        fresh = prepare_v24_plan(
            plane, source,
            allow_legacy_hostname_restore=plan.allow_legacy_hostname_restore,
            rollback_web_baseline=plan.rollback_web_baseline,
        )
        _verify_web_bundle_review(plan, fresh)
        resolved_base = getattr(fresh, "base_revision", None)
        if resolved_base is not None and int(resolved_base) != current:
            raise ConcurrencyError(
                "REVISION_CONFLICT\n"
                "Base revision: %s\n"
                "Current revision: %s\n"
                "No changes were applied.\n"
                "Re-export/review the Bundle against current state."
                % (resolved_base, current)
            )
        return fresh
    return plan


def _prepare_mixed_port_review(plane, change, catalog):
    import drlink_mgmt_sync as mgmt
    name=change["name"]
    epoch,prior=mgmt.reviewed_port_record(catalog,name)
    local=plane.conn.execute("SELECT * FROM agent_remote_services WHERE name=? COLLATE NOCASE",(name,)).fetchone()
    if bool(local is not None)!=bool(prior is not None):
        raise BundleError("Mixed Bundle port is not synchronized; no changes applied")
    prior_selector=None
    if prior:
        prior_selector=mgmt.pending_web_selector_review(catalog,prior["destination"],prior["service"],allow_fixed=True)
        target=prior_selector["destination"]
        if (local["delete_pending"] or local["pending_allocation"] or
                local["service_object"].casefold()!=prior["service"].casefold()
                or (local["destination"].casefold()!=prior["destination"].casefold()
                    and (not local["destination_client_id"] or local["destination_client_id"]!=prior["destination_client_id"]))
                or bool(local["enabled"])!=prior["enabled"] or local["endpoint_port"]!=prior["endpoint_port"]
                or (local["public_hostname"] or None)!=prior["public_hostname"]
                or prior["target_host"]!=target["target_host"] or prior["target_mode"]!=target["target_mode"]
                or prior["destination_client_id"]!=target["destination_client_id"]
                or prior["target_port"]!=prior_selector["service"]["port"]):
            raise BundleError("Mixed Bundle requires fully acknowledged prior port binding")
    desired=None
    selector=None
    if change["op"]!="DELETE":
        item=change["item"]
        desired={"destination":item["destination"],"service":item["service"],"enabled":item["enabled"],
                 "public_hostname":item.get("publicHostname",(prior or {}).get("public_hostname")),
                 "endpoint_port":(prior or {}).get("endpoint_port")}
        selector=mgmt.pending_web_selector_review(catalog,desired["destination"],desired["service"],allow_fixed=True)
    return {"epoch":epoch,"prior":prior,"prior_selector":prior_selector,"desired":desired,"selector":selector}


def _apply_mixed_port_change(plane,change):
    """Apply only a reviewed signed port effect, then project into the existing Agent DB transaction."""
    import drlink_mgmt_sync as mgmt
    review=change["port_review"]
    name=change["name"]
    catalog=mgmt.fetch_server_catalog(root=plane.root)
    if _prepare_mixed_port_review(plane,change,catalog)!=review:
        raise ConcurrencyError("PUBLICATION_CONFLICT: mixed port review changed")
    epoch=review["epoch"]
    version=mgmt.reviewed_port_version(review["prior"])
    try:
        if change["op"]=="DELETE":
            after=mgmt.reviewed_port_delete(plane.root,name,epoch,version)
            receipt=None
        else:
            after,receipt=mgmt.reviewed_port_upsert(plane.root,name,epoch,version,review["selector"],review["desired"],
                exact=review["prior"] is not None)
    except mgmt.MgmtAmbiguousWriteError:
        v24._record_agent_mgmt_effect(plane,{"op":"ambiguous-port","name":name,"root":plane.root})
        raise
    v24._record_agent_mgmt_effect(plane,{"op":"reviewed-port","name":name,"root":plane.root,
        "epoch":epoch,"prior":review["prior"],"prior_selector":review["prior_selector"],"after":after})
    change["applied_port_version"]=after
    with plane.batch():
        if receipt is None:
            plane.conn.execute("DELETE FROM agent_remote_services WHERE name=? COLLATE NOCASE",(name,))
        else:
            # Same durable runtime projection as the ordinary Agent writer; no
            # legacy online upsert or offline queue can be invoked for this effect.
            plane.conn.execute("INSERT OR REPLACE INTO agent_remote_services"
                "(name,destination,destination_client_id,service_object,enabled,status,endpoint_host,endpoint_port,"
                "pending_allocation,delete_pending,pool_class,public_hostname,reason,updated_at)"
                "VALUES(?,?,?,?,?,?,?,?,0,0,?,?,?,?)",
                (receipt["name"],receipt["destination"],receipt.get("destination_client_id"),receipt["service"],
                 int(receipt["enabled"]),"DEGRADED" if receipt["enabled"] else "DISABLED",receipt["endpoint_host"],
                 receipt["endpoint_port"],receipt["pool_class"],receipt.get("public_hostname"),
                 receipt.get("reason",""),v24.utc_now_iso()))
    change["applied_port_definition"] = (mgmt.reviewed_port_definition(receipt) if receipt else None)


def _assert_rollback_web_inventory(plane, baseline, *, catalog=None, changes=()):
    """Compare one authenticated owner inventory, excluding only this rollback's writes."""
    if baseline is None:
        return
    import drlink_mgmt_sync as mgmt
    try:
        if catalog is None:
            catalog=mgmt.fetch_server_catalog(root=plane.root)
        epoch, rows=mgmt.pending_web_catalog_records(catalog)
    except (ControlPlaneError, ValueError, OSError) as exc:
        raise ConcurrencyError("PUBLICATION_CONFLICT: current rollback FQDN inventory unavailable; review again.") from exc
    expected_epoch, prior=baseline
    changed={c["name"].casefold() for c in changes if c["op"]!="NO_CHANGE"}
    inventory={r["name"].casefold():r for r in rows}
    actual={key:row for key,row in inventory.items() if key not in changed}
    expected={key:row for key,row in prior.items() if key not in changed}
    if epoch!=expected_epoch or actual!=expected:
        raise ConcurrencyError("PUBLICATION_CONFLICT: Agent pending FQDN inventory changed during rollback; review again.")
    return catalog,inventory


def _verify_final_pending_web_bundle(plane, plan):
    """Do not commit a local snapshot that already lost its reviewed Server state."""
    changes = [c for c in plan.changes if c.get("kind") == "pending-web-publication"]
    if not changes and plan.rollback_web_baseline is None:
        return
    import drlink_mgmt_sync as mgmt
    catalog = mgmt.fetch_server_catalog(root=plane.root)
    _assert_rollback_web_inventory(plane,plan.rollback_web_baseline,catalog=catalog,changes=changes)
    epoch, rows = mgmt.pending_web_catalog_records(catalog)
    by_name = {r["name"].casefold():r for r in rows}
    port_names = {str(r.get("name","")).casefold() for r in catalog.get("ownedRemoteServices", [])}
    for change in changes:
        key = change["name"].casefold()
        reviewed_epoch, ident, generation = change["reviewed"]
        expected = change.get("applied_web_version", {"id":ident,"generation":generation})
        if (reviewed_epoch != epoch or key in port_names or
                v24._pending_web_version(by_name.get(key)) != expected):
            raise ConcurrencyError("PUBLICATION_CONFLICT: pending FQDN changed before Bundle commit; review Server state.")
        if change["item"].get("state") != "absent":
            expected_origin = {k:change["item"][v] for k,v in WEB_ORIGIN_BUNDLE_FIELDS.items()
                               if change["item"].get(v) is not None}
            actual_origin = {k:by_name[key][k] for k in WEB_ORIGIN_FIELDS if k in by_name[key]}
            if expected_origin != actual_origin:
                raise ConcurrencyError("PUBLICATION_CONFLICT: FQDN origin changed before Bundle commit")
        selector = change.get("service_review")
        if selector is not None and mgmt.pending_web_selector_review(catalog,change["item"]["destination"],change["item"]["service"]) != selector:
            raise ConcurrencyError("PUBLICATION_CONFLICT: FQDN selector changed before Bundle commit")
    for change in plan.mutating_changes:
        review=change.get("port_review")
        if review is None:
            continue
        port_epoch,record=mgmt.reviewed_port_record(catalog,change["name"])
        if (port_epoch!=review["epoch"] or mgmt.reviewed_port_version(record)!=change.get("applied_port_version")
                or mgmt.reviewed_port_definition(record)!=change.get("applied_port_definition")):
            raise ConcurrencyError("PUBLICATION_CONFLICT: mixed port changed before Bundle commit")
        if record and mgmt.pending_web_selector_review(catalog,record["destination"],record["service"],allow_fixed=True)!=review["selector"]:
            raise ConcurrencyError("PUBLICATION_CONFLICT: mixed port selector changed before Bundle commit")
    mgmt.refresh_pending_web_projection(plane,catalog)


def apply_v24_plan(
    plane: ControlPlane,
    plan: V24Plan,
    *,
    confirm: bool = False,
    command: str = "system apply configuration",
    summary: str = "apply configuration bundle",
    snapshot_meta: Optional[dict] = None,
) -> dict:
    """Apply a prepared plan against *current* authoritative state.

    Canonical contract:
      read current state -> recalculate diff/security impact -> confirm -> mutate

    Decisions are made under BEGIN IMMEDIATE so concurrent writers cannot change
    relevant state between the final security-impact decision and mutation.
    """
    confirmed = _confirm_requested(confirm)

    is_agent = str(plan.context or "").lower() == "agent"
    if is_agent and not v24._agent_synchronize_lock_held():
        # Synchronization takes this lock before writing SQLite. Apply must
        # use the same order, including its final current-state validation,
        # and retain the guard through activation/compensation.
        if plane.conn.in_transaction:
            raise ControlPlaneError("Agent Bundle apply requires the synchronization guard before a database transaction")
        import drlink_v24_runtime as runtime
        from frp_control_locks import ExclusiveFileLock, LockTimeout

        lock_path = runtime._client_state_path(plane.root).with_name("client-synchronize.lock")
        timeout = float(os.environ.get("DRLINK_SYNCHRONIZE_LOCK_TIMEOUT") or 180)
        try:
            with ExclusiveFileLock(lock_path, timeout=timeout):
                previous_depth = v24._agent_synchronize_lock_enter()
                try:
                    return apply_v24_plan(
                        plane, plan, confirm=confirm, command=command,
                        summary=summary, snapshot_meta=snapshot_meta,
                    )
                finally:
                    v24._agent_synchronize_lock_restore(previous_depth)
        except LockTimeout as exc:
            raise ControlPlaneError(
                "ERROR:\nAnother Agent synchronization is already in progress.\n\n"
                "Retry after it finishes.\n\nNo changes were applied."
            ) from exc
    compile_runtime = not is_agent
    plane._agent_mgmt_side_effects = []
    checkpoint = None
    runtime_checkpoint = None
    fresh: V24Plan = plan
    rev: Optional[int] = None
    try:
        if is_agent:
            # The preview refreshed only its in-memory catalog. Re-read the
            # authenticated Server catalog under the Agent synchronization
            # guard before the final locked validation of Apply.
            _refresh_agent_bundle_catalog(plane)
        if is_agent and plane._activation_should_run():
            checkpoint = plane._pre_activation_checkpoint()

        plane.conn.execute("BEGIN IMMEDIATE")
        try:
            fresh = _resolve_plan_for_apply(plane, plan)
            if fresh.no_change:
                rev = int(plane.current_revision())
                plane._rollback_open_transaction()
                return {"status": "NO_CHANGE", "revision": rev}

            if _plan_security_impact(fresh)["requires_confirmation"] and not confirmed:
                plane._rollback_open_transaction()
                _raise_plan_confirmation(fresh)

            if compile_runtime and plane._activation_should_run():
                # Capture under the write lock so rollback cannot restore
                # artifacts from before another writer's successful commit.
                runtime_checkpoint = plane._runtime_activation_snapshot()

            with plane.batch(isolated=True):
                for c in _ordered_v24_changes(fresh.mutating_changes):
                    _apply_one(plane, c)
                _verify_final_pending_web_bundle(plane,fresh)

            revision_snapshot = {"summary": summary}
            if snapshot_meta:
                revision_snapshot.update(dict(snapshot_meta))
            rev = plane._write_revision(
                command,
                summary,
                snapshot=revision_snapshot,
            )
            plane._audit(
                revision=int(rev),
                action=command,
                entity_type="configuration-bundle",
                entity_id=str(fresh.context or "bundle"),
                operation="rollback" if command.startswith("system rollback ") else "apply",
                after=summary,
                impact=json.dumps(
                    {
                        "base_revision": getattr(plan, "base_revision", None),
                        "resolved_revision": getattr(fresh, "base_revision", None),
                        "security_impact": list(fresh.security_impact or [])[:20],
                    },
                    sort_keys=True,
                )[:2000],
            )
            if compile_runtime and plane._activation_should_run():
                try:
                    if plane._forced_activation_failure():
                        raise ControlPlaneError("simulated activation failure")
                    plane.compile_runtime()
                except Exception:
                    raise ControlPlaneError(
                        "ERROR:\nRuntime activation failed.\n\n"
                        "Previous configuration was restored.\n"
                        "No configuration changes remain active."
                    ) from None
            # A live authorization reader must see either the preceding valid
            # revision or the complete new revision and its active generation.
            plane._commit_open_transaction()
        except ConfirmationRequired:
            plane._rollback_precommit_runtime(runtime_checkpoint)
            raise
        except ConcurrencyError:
            plane._rollback_precommit_runtime(runtime_checkpoint)
            raise
        except ControlPlaneError:
            plane._rollback_precommit_runtime(runtime_checkpoint)
            raise
        except Exception as exc:
            plane._rollback_precommit_runtime(runtime_checkpoint)
            if isinstance(exc, sqlite3.IntegrityError) and "foreign key" in str(exc).lower():
                raise ControlPlaneError(
                    "ERROR:\nCannot apply this change because a referenced dependency still exists.\n\n"
                    "No changes were applied.\n\n"
                    "Remove dependent Rules or Groups first, or include them in the same "
                    "ConfigurationBundle with dependency-aware delete ordering."
                ) from exc
            raise ControlPlaneError("No changes were applied. %s" % exc) from exc
        except BaseException:
            plane._rollback_precommit_runtime(runtime_checkpoint)
            plane._rollback_open_transaction()
            raise

        if is_agent and any(c["kind"] == "remote-service" for c in fresh.mutating_changes):
            _finalize_agent_bundle_runtime(plane, fresh, checkpoint)
            checkpoint = None
        elif is_agent:
            # Pending reservations have no local FRP generation or active route.
            # Do not restart/activate a working Agent for a pending-only Bundle.
            plane._agent_mgmt_side_effects = []
    except BaseException as exc:  # an interrupt leaves the Server as it was, too
        msg = str(exc) or type(exc).__name__
        if is_agent and getattr(plane, "_agent_mgmt_side_effects", None):
            # A later conflict/confirmation is not proof that earlier writes
            # were untouched. Only an empty effect journal proves that no
            # compensation remains to be attempted, never the error wording.
            report = v24.reconcile_agent_mgmt_side_effects(plane, root=plane.root)
            if not report.get("ok"):
                details = "\n".join("  %s" % f for f in (report.get("failures") or [])) or "  unknown"
                raise ControlPlaneError(
                    "ERROR:\nConfigurationBundle apply failed after Server mutation.\n\n"
                    "PARTIAL: Server Remote Service state could not be fully restored.\n"
                    "RECOVERY_REQUIRED\n\n"
                    "Compensation failures:\n%s\n\n"
                    "Original error:\n%s\n\n"
                    "Run:\n  system diagnostics" % (details, msg)
                ) from exc
            if isinstance(exc, (ConfirmationRequired, ConcurrencyError)):
                raise ControlPlaneError("ConfigurationBundle interrupted after Server mutation. Previous desired configuration was restored.\n" + msg) from exc
        elif is_agent:
            v24.reconcile_agent_mgmt_side_effects(plane, root=plane.root)
        raise
    finally:
        plane._cleanup_activation_checkpoint(checkpoint)
        plane._agent_mgmt_side_effects = []
    return {"status": "APPLIED", "revision": int(rev if rev is not None else plane.current_revision())}

def _finalize_agent_bundle_runtime(plane: ControlPlane, plan: V24Plan, checkpoint) -> None:
    """Activate Agent runtime after the desired-state transaction commits."""
    import drlink_v24_runtime as runtime

    try:
        applied = runtime.apply_agent_runtime(plane, root=plane.root)
    except (Exception, KeyboardInterrupt) as exc:  # an interrupt goes back on both sides, too
        applied = {"ok":False,"error":str(exc) or "interrupted"}
    if applied.get("skipped") or applied.get("ok"):
        runtime.mark_runtime_status(plane, ok=True, generation=int(applied.get("generation") or 0))
        v24._push_agent_remote_service_status(plane, root=plane.root)
        plane._agent_mgmt_side_effects = []
        return
    local_restored = False
    if checkpoint:
        try:
            plane._rollback_activation(checkpoint)
            local_restored = True
        except Exception as exc:
            report = v24.reconcile_agent_mgmt_side_effects(plane, root=plane.root)
            if report.get("ok"):
                raise ControlPlaneError(
                    "ERROR:\nApply failed and automatic rollback was not fully successful.\n\n"
                    "The current runtime state may require operator attention.\n\n"
                    "Run:\n  system diagnostics"
                ) from exc
            details = "\n".join("  %s" % f for f in (report.get("failures") or [])) or "  unknown"
            raise ControlPlaneError(
                "ERROR:\nApply failed and automatic rollback was not fully successful.\n\n"
                "PARTIAL: Server Remote Service state could not be fully restored.\n"
                "RECOVERY_REQUIRED\n\n"
                "Compensation failures:\n%s\n\n"
                "Run:\n  system diagnostics" % details
            ) from exc
    v24.raise_agent_mgmt_activation_failure(
        plane, root=plane.root, local_restored=local_restored
    )


def _bundle_incomplete_rule_error(exc: ControlPlaneError, family: str) -> ControlPlaneError:
    """Re-word the shared "Access rule is incomplete" error for bundle input.

    set_access_rule() is shared with the CLI, whose wording names the wizard
    choice ("mode whitelist"). A bundle author edits a YAML key, so name it.
    """
    text = str(exc)
    if "Access rule is incomplete" not in text:
        return exc
    key = "internetAccess" if family == "internet" else "remoteAccess"
    allowed = "whitelist" if family == "internet" else "blacklist or whitelist"
    for cli_line in ("  mode whitelist", "  mode blacklist|whitelist"):
        if ("\n%s\n" % cli_line) in text:
            text = text.replace(
                "\n%s\n" % cli_line,
                "\n  %s.mode (add `mode: %s` under `%s:` in the bundle)\n"
                % (key, allowed.replace(" or ", "` or `mode: "), key),
            )
            return ControlPlaneError(text)
    return exc


def _apply_one(plane: ControlPlane, change: dict, *, server_reachable_override: Optional[bool] = None,
               local_validation: bool = False) -> None:
    kind = change["kind"]
    item = change.get("item") or {}
    name = change.get("name")
    op = change["op"]
    if kind == "network-object":
        if op == "DELETE":
            v24.unset_network_object(plane, name)
        else:
            v24.set_network_object(
                plane,
                name,
                type=item.get("type"),
                value=item.get("value"),
                oneshot=True,
            )
    elif kind == "network-group":
        if op == "DELETE":
            plane.unset_object_group(name)
        else:
            v24.set_network_group(plane, name, members=list(item.get("members") or []), oneshot=True)
    elif kind == "service-object":
        if op == "DELETE":
            v24.unset_service_object(plane, name)
        else:
            v24.set_service_object(
                plane, name, type=item.get("type"), port=int(item.get("port")),
                application=item.get("application"), oneshot=True,
                clear_application="application" in item and item["application"] is None,
            )
    elif kind == "service-group":
        if op == "DELETE":
            v24.unset_service_group(plane, name)
        else:
            v24.set_service_group(plane, name, members=list(item.get("members") or []), oneshot=True)
    elif kind == "permission-object":
        if op == "DELETE":
            v24.unset_permission_object(plane, name)
        else:
            v24.set_permission_object(
                plane, name, permissions=list(item.get("permissions") or []), oneshot=True
            )
    elif kind == "permission-group":
        if op == "DELETE":
            v24.unset_permission_group(plane, name)
        else:
            v24.set_permission_group(plane, name, members=list(item.get("members") or []), oneshot=True)
    elif kind.endswith("-access") and op in ("RESET", "CONFIGURE"):
        family = kind.replace("-access", "")
        if op == "RESET":
            v24.reset_access_policy(plane, family, confirm=True)
        else:
            if change.get("mode"):
                v24.ensure_policy_mode(plane, family, change["mode"], oneshot=True)
            if change.get("enforcement"):
                # Only Remote Access can be stopped before it has a policy.
                pol = v24.get_access_policy(plane, family)
                if pol["mode"] is not None or family == "remote":
                    v24.set_policy_enforcement(plane, family, str(change["enforcement"]).lower(), confirm=True)
    elif kind.endswith("-access-rule"):
        family = kind.replace("-access-rule", "")
        if op == "DELETE":
            if family == "ai":
                v24.unset_ai_access_rule(plane, name, confirm=True)
            else:
                v24.unset_access_rule(plane, family, name, confirm=True)
        else:
            # Effective enabled is materialized during prepare/re-diff. Fall back
            # to existing-state preservation if a caller omitted the key.
            if "enabled" in item:
                enabled = bool(item.get("enabled"))
            else:
                if family == "ai":
                    existing_rule = plane.conn.execute(
                        "SELECT enabled FROM ai_policy_rules WHERE name = ? COLLATE NOCASE",
                        (name,),
                    ).fetchone()
                else:
                    existing_rule = plane._get_rule(family, name)
                enabled = _materialize_enabled(
                    item,
                    bool(existing_rule["enabled"]) if existing_rule is not None else None,
                )
            if family == "ai":
                v24.set_ai_access_rule(
                    plane,
                    name,
                    mode=change.get("mode") or item.get("mode"),
                    source=item.get("source"),
                    destination=item.get("destination"),
                    permission=item.get("permission"),
                    paths=item.get("paths") if "paths" in item else None,
                    execution=item.get("execution"),
                    clear_execution="execution" in item and item["execution"] is None,
                    **({"job_timeout_seconds": item["job_timeout_seconds"]}
                       if "job_timeout_seconds" in item else {}),
                    enabled=bool(enabled),
                    oneshot=True,
                    confirm=True,
                    expires=item.get("expires"),
                    expires_restore=True,
                )
            else:
                try:
                    v24.set_access_rule(
                        plane,
                        family,
                        name,
                        mode=change.get("mode") or item.get("mode"),
                        source=item.get("source"),
                        destination=item.get("destination"),
                        service=item.get("service"),
                        enabled=bool(enabled),
                        oneshot=True,
                        confirm=True,
                        expires=item.get("expires"),
                        expires_restore=True,
                    )
                except ControlPlaneError as exc:
                    reworded = _bundle_incomplete_rule_error(exc, family)
                    if reworded is exc:
                        raise
                    raise reworded from exc
    elif kind == "pending-web-publication":
        if local_validation:
            return  # already validated against signed catalog; no remote dry-run write
        fields = {}
        if op != "DELETE":
            fields = {"publication":"fqdn","destination":item["destination"],"service":item["service"],
                      "enabled":"yes" if item["enabled"] else "no","application":item["application"],
                      "public-scheme":item["publicScheme"],
                      "hostname":"auto" if item["hostnameIntent"] == "auto" else item["publicHostname"]}
            for k,v in WEB_ORIGIN_BUNDLE_FIELDS.items():
                if v in item:
                    fields[WEB_ORIGIN_CLI_FIELDS[k]]=item[v] if item[v] is not None else "none"
            if item["tlsMode"] is not None:
                fields["tls"] = item["tlsMode"]
            if item["hostnameIntent"] == "auto" and "publicHostname" in item:
                fields["assigned-hostname"] = item["publicHostname"]
        result = v24.change_pending_web_agent(plane, name, fields, cancel=op=="DELETE",
            observed=change.get("observed"), reviewed=change["reviewed"],
            selector_review=change.get("service_review"), prior_selector_review=change.get("prior_selector_review"), _bundle_effect=True)
        change["applied_web_version"] = v24._pending_web_version(None if op=="DELETE" else result)
    elif kind == "remote-service":
        if change.get("port_review") is not None and not local_validation:
            _apply_mixed_port_change(plane,change)
            return
        reachable = (v24.detect_server_reachable(plane, plane.root)
                     if server_reachable_override is None else server_reachable_override)
        if op == "DELETE":
            v24.unset_remote_service_agent(
                plane, name, root=plane.root, server_reachable=reachable
            )
        else:
            if "enabled" not in item:
                existing = plane.conn.execute(
                    "SELECT enabled FROM agent_remote_services WHERE name = ? COLLATE NOCASE AND delete_pending = 0",
                    (name,),
                ).fetchone()
                _materialize_enabled(
                    item,
                    bool(existing["enabled"]) if existing is not None else None,
                )
            v24.set_remote_service_agent(
                plane,
                name,
                destination=item.get("destination"),
                service=item.get("service"),
                public_hostname=(
                    (item.get("publicHostname") or "")
                    if "publicHostname" in item else None
                ),
                enabled=bool(item["enabled"]),
                oneshot=True,
                root=plane.root,
                server_reachable=reachable,
                _local_validation=local_validation,
                allow_legacy_hostname_restore=bool(
                    change.get("allow_legacy_hostname_restore")
                ),
            )
    else:
        raise ControlPlaneError("Unsupported bundle change: %s" % kind)


def prepare_v24_rollback(plane: ControlPlane, target_text: str) -> V24Plan:
    """Prepare a local revision rollback with its volatile authenticated Web baseline."""
    captured=[]
    text=build_v24_rollback_bundle(plane,target_text,pending_web_capture=captured)
    return prepare_v24_plan(plane,text,own=True,allow_legacy_hostname_restore=True,
                            rollback_web_baseline=captured[0] if captured else None)


def build_v24_rollback_bundle(plane: ControlPlane, target_text: str, *, pending_web_capture=None) -> str:
    """Build exact desired state for a revision rollback.

    ConfigurationBundle input is merge-oriented, so omissions normally
    preserve current resources. Rollback instead materializes state: absent
    entries for resources or rules that exist now but not in the target.
    """
    target = parse_v24_bundle(target_text, own=True)
    current = parse_v24_bundle(export_configuration_v24(plane,live_pending=True,
        require_current_pending=True,pending_web_capture=pending_web_capture), own=True)
    if target["context"] != current["context"]:
        raise BundleError(
            "ERROR:\nRollback snapshot role does not match the current host.\n\n"
            "No changes were applied."
        )

    body = copy.deepcopy(target["body"])
    current_body = current["body"]
    context = target["context"]
    # This rollback Bundle is generated from current authoritative state.
    # Bind its optimistic-concurrency guard to the current revision rather
    # than to the historical snapshot's exported sourceRevision.
    # Never bless an intervening edit by reading the revision again after
    # the rollback resource set has already been captured.
    body["sourceRevision"] = current_body["sourceRevision"]

    def reconcile_named_list(key: str) -> None:
        target_items = list(body.get(key) or [])
        current_items = list(current_body.get(key) or [])
        target_names = {
            str(item.get("name") or "").strip().lower()
            for item in target_items
            if isinstance(item, dict)
            and item.get("name")
            and str(item.get("state") or "").strip().lower() != "absent"
        }
        extras = []
        for item in current_items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if name and name.lower() not in target_names:
                absent={"name":name,"state":"absent"}
                if context=="agent" and key=="remoteServices":
                    absent["publication"]=item.get("publication","port")
                extras.append(absent)
        if target_items or extras or key in body:
            body[key] = target_items + extras

    if context == "agent":
        # Canonical historical Agent snapshots omit an unset public hostname.
        # Materialize it only for rollback (exact state), not normal merge
        # Bundles. Never add a present-state field to an absent record.
        current_web={str(r.get("name","")).casefold():r for r in current_body.get("remoteServices",[])
                     if isinstance(r,dict) and r.get("publication")=="fqdn"}
        for item in body.get("remoteServices") or []:
            if isinstance(item, dict) and str(item.get("state") or "").strip().lower() != "absent":
                if item.get("publication") == "fqdn":
                    now=current_web.get(str(item.get("name","")).casefold(),{})
                    for field in WEB_ORIGIN_BUNDLE_FIELDS.values():
                        if field in now:
                            item.setdefault(field,None)
                else:
                    # Historical snapshots describe port publications only.
                    # A rollback must not silently treat one as an FQDN patch.
                    item["publication"] = "port"
                    item.setdefault("publicHostname", None)
        reconcile_named_list("remoteServices")
    else:
        for key in (
            "networkObjects",
            "networkGroups",
            "serviceObjects",
            "serviceGroups",
            "permissionObjects",
            "permissionGroups",
        ):
            reconcile_named_list(key)

        # An export omits what is not set. Rolling back means taking it away again.
        def clear_later_additions(target_items, current_items, cleared):
            now = {str(item.get("name") or "").lower(): item for item in current_items or [] if isinstance(item, dict)}
            for item in target_items or []:
                if isinstance(item, dict) and str(item.get("state") or "").strip().lower() != "absent":
                    present = now.get(str(item.get("name") or "").lower(), {})
                    for field, nothing in cleared.items():
                        if field in present:
                            item.setdefault(field, nothing)

        clear_later_additions(body.get("serviceObjects"), current_body.get("serviceObjects"), {"application": None})
        for key in ("remoteAccess", "internetAccess", "aiAccess"):
            target_section = body.get(key)
            current_section = current_body.get(key)
            if target_section is None:
                if current_section is not None:
                    body[key] = {"state": "absent"}
                continue
            if not isinstance(target_section, dict):
                continue
            if str(target_section.get("state") or "").strip().lower() == "absent":
                continue
            current_rules = []
            if isinstance(current_section, dict):
                current_rules = list(current_section.get("rules") or [])
            target_rules = list(target_section.get("rules") or [])
            clear_later_additions(target_rules, current_rules,
                                  {"expires": "never", **({"execution": None, "job_timeout_seconds": None} if key == "aiAccess" else {})})
            target_names = {
                str(item.get("name") or "").strip().lower()
                for item in target_rules
                if isinstance(item, dict)
                and item.get("name")
                and str(item.get("state") or "").strip().lower() != "absent"
            }
            extras = []
            for item in current_rules:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if name and name.lower() not in target_names:
                    extras.append({"name": name, "state": "absent"})
            if target_rules or extras or "rules" in target_section:
                target_section["rules"] = target_rules + extras

    return _yaml().safe_dump(
        {"configurationBundle": body},
        sort_keys=False,
        default_flow_style=False,
    )


def _export_selector_union(plane: ControlPlane, body: dict, names: list, *, service: bool = False) -> str:
    """Represent legacy multi-selector OR semantics with a canonical Group.

    Export is read-only. Synthetic groups exist in the exported document only,
    use existing public fields, and cannot replace a conflicting operator name.
    """
    import hashlib

    names = list(dict.fromkeys(names))
    if len(names) <= 1:
        return names[0] if names else '-'
    members = set()
    section = 'serviceGroups' if service else 'networkGroups'
    for name in names:
        if service:
            obj = v24.get_service_object(plane, name)
            if obj is not None:
                members.add(obj['name'])
                continue
            group = plane.conn.execute('SELECT id FROM service_groups WHERE name=? COLLATE NOCASE', (name,)).fetchone()
            if group is None:
                raise BundleError('Cannot export missing Service selector: %s' % name)
            members.update(row['name'] for row in plane.conn.execute(
                'SELECT s.name FROM service_group_members m JOIN service_objects s '
                'ON s.id=m.service_object_id WHERE m.group_id=?', (group['id'],)))
        else:
            obj = plane.get_object(name)
            if obj is not None:
                members.add(obj['name'])
                continue
            group = plane.get_object_group(name)
            if group is None:
                raise BundleError('Cannot export missing Network selector: %s' % name)
            members.update(row['name'] for row in plane._expand_group_members(group['id'], set()))
    ordered = sorted(members, key=str.lower)
    if not ordered:
        raise BundleError('Cannot export an empty selector union')
    digest = hashlib.sha256(json.dumps(ordered, separators=(',', ':')).encode()).hexdigest()[:20]
    base = 'export-%s-union-%s' % ('service' if service else 'network', digest)
    groups = body.setdefault(section, [])
    existing = {item['name'].lower(): item for item in groups}
    suffix = 0
    while True:
        name = base + ('-%s' % suffix if suffix else '')
        prior = existing.get(name.lower())
        if prior is not None and sorted(prior['members'], key=str.lower) == ordered:
            return prior['name']
        collision = v24.get_service_object(plane, name) if service else plane.get_object(name)
        if prior is None and collision is None:
            groups.append({'name': name, 'members': ordered})
            groups.sort(key=lambda item: item['name'].lower())
            return name
        suffix += 1


def _pending_web_export_rows(plane, *, live_pending=False, require_current_pending=False, pending_web_capture=None):
    """Pure cached snapshot for revision capture; optional signed live public export."""
    import drlink_mgmt_sync as mgmt
    try:
        cached = mgmt.cached_pending_web_publications(plane)
        if live_pending and mgmt.use_live_mgmt_path(plane.root) and v24.detect_server_reachable(plane, plane.root):
            catalog = mgmt.fetch_server_catalog(root=plane.root)
            if "pendingWebPublicationCAS" in catalog:
                epoch, rows=mgmt.pending_web_catalog_records(catalog)
                if pending_web_capture is not None:
                    pending_web_capture.append((epoch,{r["name"].casefold():r for r in rows}))
                return rows
            if cached:
                _bundle_error("Server no longer advertises pending FQDN support; cannot export an incomplete snapshot")
        if not cached:
            return []
        if require_current_pending:
            _bundle_error("Rollback of known pending FQDNs requires a current authenticated Server catalog")
        return mgmt.pending_web_catalog_records({
            "pendingWebPublicationCAS":1,
            "pendingWebPublicationEpoch":cached[0]["server_epoch"],
            "ownedPendingWebPublications":cached})[1]
    except BundleError:
        raise
    except (ControlPlaneError, ValueError, KeyError, TypeError, OSError) as exc:
        raise BundleError("Cannot export pending FQDN configuration safely. No configuration file was written.") from exc


def export_configuration_v24(plane: ControlPlane, *, live_pending=False, require_current_pending=False,
                             pending_web_capture=None) -> str:
    """Capture configuration and its local revision from one read snapshot."""
    if require_current_pending and not live_pending:
        raise ValueError("Current pending FQDN inventory requires live export")
    own_snapshot=not plane.conn.in_transaction
    if own_snapshot:
        plane.conn.execute("BEGIN")
    try:
        return _export_configuration_v24_snapshot(plane,live_pending=live_pending,
            require_current_pending=require_current_pending,pending_web_capture=pending_web_capture)
    finally:
        if own_snapshot:
            plane._rollback_open_transaction()


def _export_configuration_v24_snapshot(plane, *, live_pending, require_current_pending,pending_web_capture):
    role = v24.detect_cli_role(plane.root)
    if role == "agent":
        pending = _pending_web_export_rows(plane,live_pending=live_pending,
            require_current_pending=require_current_pending,pending_web_capture=pending_web_capture)
        services = []
        for row in plane.conn.execute(
            "SELECT * FROM agent_remote_services WHERE delete_pending = 0 ORDER BY name"
        ):
            services.append(
                {
                    "name": row["name"],
                    "publication": "port",
                    "destination": row["destination"],
                    "service": row["service_object"],
                    "enabled": bool(row["enabled"]),
                    **({"publicHostname": row["public_hostname"]} if row["public_hostname"] else {}),
                }
            )
        names = {r["name"].casefold() for r in services}
        for row in pending:
            if row["name"].casefold() in names:
                _bundle_error("Remote Service has conflicting port and pending FQDN definitions")
            v24._pending_web_restore_fields(row)
            item = {"name":row["name"],"publication":"fqdn","destination":row["destination"],
                    "service":row["service"],"enabled":row["desired_enabled"],
                    "application":row["application"],"publicScheme":row["public_scheme"],
                    "tlsMode":row["tls_mode"],"hostnameIntent":row["hostname_intent"],
                    "publicHostname":row["public_hostname"],
                    **{v:row[k] for k,v in WEB_ORIGIN_BUNDLE_FIELDS.items() if k in row}}
            services.append(item)
        services.sort(key=lambda r:r["name"].casefold())
        doc = {
            "configurationBundle": {
                "context": "agent",
                "sourceRevision": int(plane.current_revision()),
                "remoteServices": services,
            }
        }
    else:
        body: dict[str, Any] = {
            "context": "server",
            "sourceRevision": int(plane.current_revision()),
        }
        nos = []
        # The public Bundle schema represents one real value per Network
        # Object. Legacy incremental CRUD could leave an empty object, or
        # multiple values; the display placeholder "-" is not a CIDR and
        # exporting the first of multiple values silently loses policy state.
        # Fail before writing a file or claiming rollback availability.
        from drlink_control_plane import normalize_object_value

        type_map = {"host": "ip", "network": "cidr", "fqdn": "fqdn"}
        for obj in plane.list_objects():
            if obj.get("origin") == "managed" or obj["type"] == "managed_endpoint":
                continue
            if obj["name"].casefold() == v24.SERVER_SELF_TARGET.casefold():
                _bundle_error(
                    "Cannot serialize a legacy Network Object using the reserved Server "
                    "target name 'server:self'. Resolve that legacy object before export."
                )
            values = obj.get("values") or []
            if obj["type"] not in type_map or len(values) != 1:
                _bundle_error(
                    "Network Object '%s' cannot be represented in a v2.4 ConfigurationBundle "
                    "(expected exactly one value). Inspect: show network-object %s. "
                    "Complete or explicitly remove the obsolete object through the public CLI, "
                    "then retry export. No configuration file was written." % (obj["name"], obj["name"])
                )
            value = normalize_object_value(obj["type"], values[0])
            nos.append(
                {
                    "name": obj["name"],
                    "type": type_map[obj["type"]],
                    "value": value,
                }
            )
        if nos:
            body["networkObjects"] = nos
        ngs = []
        for g in plane.conn.execute("SELECT * FROM object_groups ORDER BY name"):
            members = [m["name"] for m in plane._expand_group_members(g["id"], set())]
            ngs.append({"name": g["name"], "members": members})
        if ngs:
            body["networkGroups"] = ngs
        sos = []
        for row in plane.conn.execute("SELECT name, type, port, application FROM service_objects ORDER BY name"):
            item = {"name": row["name"], "type": row["type"], "port": int(row["port"])}
            if row["application"] is not None:
                item["application"] = row["application"]
            sos.append(item)
        if sos:
            body["serviceObjects"] = sos
        sgs = []
        for g in plane.conn.execute("SELECT * FROM service_groups ORDER BY name"):
            members = [
                r["name"]
                for r in plane.conn.execute(
                    "SELECT s.name FROM service_group_members m JOIN service_objects s ON s.id = m.service_object_id WHERE m.group_id = ?",
                    (g["id"],),
                )
            ]
            sgs.append({"name": g["name"], "members": members})
        if sgs:
            body["serviceGroups"] = sgs
        pos = []
        for p in plane.conn.execute("SELECT * FROM permission_objects ORDER BY name"):
            perms = [
                r["permission"]
                for r in plane.conn.execute(
                    "SELECT permission FROM permission_object_members WHERE permission_object_id = ?",
                    (p["id"],),
                )
            ]
            pos.append({"name": p["name"], "permissions": perms})
        if pos:
            body["permissionObjects"] = pos
        pgs = []
        for g in plane.conn.execute("SELECT * FROM permission_groups ORDER BY name"):
            members = [
                r["name"]
                for r in plane.conn.execute(
                    "SELECT p.name FROM permission_group_members m JOIN permission_objects p ON p.id = m.permission_object_id WHERE m.group_id = ?",
                    (g["id"],),
                )
            ]
            pgs.append({"name": g["name"], "members": members})
        if pgs:
            body["permissionGroups"] = pgs
        for family, key in (("remote", "remoteAccess"), ("internet", "internetAccess")):
            pol = v24.get_access_policy(plane, family)
            if pol["mode"] is None:
                if pol["enforcement"] != "enabled":
                    body[key] = {"enforcement": pol["enforcement"]}
                continue
            rules = []
            for rule in plane.conn.execute(
                "SELECT * FROM policy_rules WHERE plane = ? ORDER BY name", (family,)
            ):
                view = plane._rule_view(rule)
                service_names = []
                for ref in plane.conn.execute(
                    "SELECT ref_kind, ref_id FROM rule_service_refs WHERE rule_id = ?", (rule['id'],)
                ):
                    table = 'service_objects' if ref['ref_kind'] == 'service_object' else 'service_groups'
                    item = plane.conn.execute('SELECT name FROM %s WHERE id=?' % table, (ref['ref_id'],)).fetchone()
                    if item is None:
                        raise BundleError('Cannot export a missing Service reference')
                    service_names.append(item['name'])
                svc = _export_selector_union(plane, body, service_names, service=True)
                rules.append(
                    {
                        "name": view["name"],
                        "source": _export_selector_union(plane, body, view.get("sources") or []),
                        "destination": _export_selector_union(plane, body, view.get("destinations") or []),
                        "service": svc,
                        "enabled": bool(view["enabled"]),
                        **({"expires": view["expires_at"]} if view.get("expires_at") else {}),
                    }
                )
            body[key] = {
                "mode": pol["mode"],
                "enforcement": pol["enforcement"],
                "rules": rules,
            }
        pol = v24.get_access_policy(plane, "ai")
        if pol["mode"] is not None:
            rules = []
            for row in plane.conn.execute("SELECT * FROM ai_policy_rules ORDER BY name"):
                view = _ai_rule_view(plane, row)
                rule_doc = {
                    "name": row["name"],
                    "source": view["source"],
                    "destination": view["destination"],
                    "permission": view["permission"],
                    "enabled": bool(view["enabled"]),
                }
                # Always export path scopes so same-state reapply is NO CHANGE.
                rule_doc["paths"] = list(view.get("paths") or [])
                if view.get("expires_at"):
                    rule_doc["expires"] = view["expires_at"]
                if view["execution"] is not None:
                    rule_doc["execution"] = view["execution"]
                if view.get("job_timeout_seconds") is not None:
                    rule_doc["job_timeout_seconds"] = view["job_timeout_seconds"]
                rules.append(rule_doc)
            body["aiAccess"] = {
                "mode": pol["mode"],
                "enforcement": pol["enforcement"],
                "rules": rules,
            }
        doc = {"configurationBundle": body}
    return _yaml().safe_dump(doc, sort_keys=False)


def read_bundle_stdin_with_end(stdin_text: Optional[str] = None) -> str:
    """Read stdin until a line containing only :end (canonical paste terminator)."""
    import sys

    if stdin_text is not None:
        return _strip_end_terminator(stdin_text)
    sys.stdout.write(
        "Paste ConfigurationBundle YAML below.\nFinish with a line containing only:\n:end\n\n"
    )
    sys.stdout.flush()
    lines = []
    size = 0
    while True:
        # Bounded read: a single unterminated line cannot exhaust memory.
        try:
            line = sys.stdin.readline(MAX_BUNDLE_BYTES + 1)
        except UnicodeDecodeError as exc:
            raise BundleError(NOT_UTF8) from exc
        if line == "":
            break
        if line.rstrip("\r\n") == ":end":
            break
        size += len(line.encode("utf-8", "replace"))
        if size > MAX_BUNDLE_BYTES:
            raise bundle_too_large_error()
        lines.append(line)
    return "".join(lines)

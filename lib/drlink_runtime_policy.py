#!/usr/bin/env python3
"""Canonical runtime policy adapters for Data Relay Link packet paths.

SQLite (/var/lib/drlink/drlink.db) is the sole control-plane authority.
Derived artifacts under /var/lib/drlink/runtime/ are non-authoritative caches.
Legacy JSON stores (access-control.json, egress-control.json, registry.json,
service-profiles.json) must not decide live allow/deny.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sys
import threading
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Optional

_LIB_DIR = Path(__file__).resolve().parent
if str(_LIB_DIR) not in sys.path:
    sys.path.insert(0, str(_LIB_DIR))

from drlink_control_db import (
    ControlPlaneError,
    DatabaseCorruptError,
    SchemaTooNewError,
    db_path,
    resolve_root,
    runtime_dir,
    utc_now_iso,
)
from drlink_control_plane import ControlPlane, RequestSpoolMaintenance, coherent_read
import drlink_transitions as _transitions

DECISION_ALLOW = "ALLOW"
DECISION_DENY = "DENY"

# SQLite leaks database fds when several connections are open together and a
# long-lived connection outlives them. Request-private planes stay thread-safe
# (they do not share the cached connection) but only one may be open at a time.
_ISOLATED_CONN_LOCK = threading.Lock()


def _release_isolated_conn_lock() -> None:
    try:
        _ISOLATED_CONN_LOCK.release()
    except RuntimeError:
        pass

REASON_UNMAPPED_PROXY = "UNMAPPED_PROXY"
REASON_SERVICE_DISABLED = "SERVICE_DISABLED"
REASON_AUTHORIZATION_ERROR = "AUTHORIZATION_ERROR"
REASON_POLICY_DENY = "POLICY_DENY"
REASON_IMPLICIT_DENY = "IMPLICIT_DENY"
REASON_GENERATION_MISMATCH = "GENERATION_MISMATCH"
REASON_DB_UNAVAILABLE = "DB_UNAVAILABLE"
REASON_RELAY_DISABLED = "RELAY_DISABLED"
REASON_RELAY_MISSING = "RELAY_MISSING"

_HOST_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_host_id_part(hostname: str) -> str:
    text = str(hostname or "").strip().rstrip(".")
    if "." in text:
        text = text.split(".", 1)[0]
    return _HOST_SAFE_RE.sub("-", text)


def expected_host_id(hostname: str, machine_id: str) -> str:
    mid = str(machine_id or "")
    return "%s-%s" % (sanitize_host_id_part(hostname), mid[:8])


def expected_proxy_name(hostname: str, machine_id: str, service_id: str) -> str:
    return "%s-%s" % (expected_host_id(hostname, machine_id), str(service_id).strip().lower())


def root_from_cfg(cfg: Optional[dict] = None) -> Optional[str]:
    env = resolve_root(None)
    if env:
        return env
    for key in ("FRP_DEPLOY_TEST_ROOT", "FRP_CTL_TEST_ROOT", "DRLINK_TEST_ROOT"):
        value = (os.environ.get(key) or "").strip()
        if value:
            return value
    if cfg:
        explicit = str(cfg.get("control_plane_root") or cfg.get("deploy_root") or "").strip()
        if explicit:
            return explicit
        db = str(cfg.get("control_db_file") or cfg.get("drlink_db") or "").strip()
        if db:
            path = Path(db)
            # .../var/lib/drlink/drlink.db → deploy root above var/
            parts = path.parts
            if "var" in parts:
                idx = parts.index("var")
                if idx > 0:
                    return str(Path(*parts[:idx])) if idx > 1 else "/"
            parent = path.parent.parent.parent  # drlink → lib → var
            if parent != path:
                return str(parent)
    return None


def open_plane(cfg: Optional[dict] = None, root: Optional[str] = None, *,
               spool_maintenance: Optional[RequestSpoolMaintenance] = None) -> ControlPlane:
    resolved = root or root_from_cfg(cfg)
    if spool_maintenance is None:
        return ControlPlane(resolved)
    return ControlPlane(resolved, spool_maintenance=spool_maintenance)


@coherent_read
def generation_status(
    plane: ControlPlane, plane_name: str, *, validated_revision: Optional[int] = None
) -> dict:
    if validated_revision is None:
        # Direct CLI and standalone callers verify everything this decision can
        # read. Only an already-validated runtime cache may opt out.
        st = plane.decision_status()
    else:
        # PolicyCache/ControlPlaneCache validated the exact DB fingerprint on
        # first load and on every change. Check the revision and this plane's
        # generation on the request's own SQLite connection; any racing update
        # is a fail-closed mismatch.
        rev = plane.current_revision()
        st = {
            "revision": rev,
            "generations": {
                row["plane"]: dict(row)
                for row in plane.conn.execute("SELECT * FROM runtime_generations")
            },
            "db_healthy": rev == int(validated_revision),
        }
    # Each Access Plane is judged on its own generation. A shared change moves
    # the one revision every plane is compared with, and a failed activation
    # marks every plane, so nothing another plane reports can add to this.
    gen = (st.get("generations") or {}).get(plane_name) or {}
    mismatch = not st.get("db_healthy") if validated_revision is not None else False
    if gen.get("status") == "mismatch":
        mismatch = True
    if gen.get("status") == "active" and gen.get("generation") != st.get("revision"):
        mismatch = True
    healthy = bool(st.get("db_healthy")) and not mismatch
    return {
        "healthy": healthy,
        "revision": st.get("revision"),
        "generation": gen.get("generation"),
        "status": gen.get("status"),
        "db_healthy": st.get("db_healthy"),
        "mismatch": mismatch,
        "error": gen.get("error") or ("generation mismatch" if mismatch else ""),
    }


@coherent_read
def cached_generation_status(plane: ControlPlane, plane_name: str, validated_revision: int) -> dict:
    # Revalidate a new snapshot fully before adopting its revision. The strict
    # generation_status fast path still rejects unvalidated/stale revisions.
    if plane.current_revision() != int(validated_revision):
        return generation_status(plane, plane_name)
    return generation_status(plane, plane_name, validated_revision=validated_revision)


def _expiry_relay_for(root: Optional[str]) -> Optional[str]:
    """Relay socket for an enforcement process that cannot write the Control DB (the egress account).

    Root services (drlink-access, the MCP Bridge) can write the DB and record the observation themselves.
    """
    try:
        if os.access(db_path(root), os.W_OK):
            return None
    except OSError:
        return None
    import drlink_expiry_relay

    return drlink_expiry_relay.socket_path(root)


def _observe_lapsed(observe) -> None:
    """Best effort: audit that a denial came from an expired Rule; never alters the decision."""
    try:
        observe()
    except Exception as exc:
        # The decision is already made; a failed audit write must be visible, not silently lost.
        logging.getLogger("drlink.runtime_policy").warning("rule-expiry-observed audit not recorded: %s", exc)


def parse_remote_addr(remote_addr: str) -> str:
    text = str(remote_addr or "").strip()
    if not text:
        raise ControlPlaneError("missing source address")
    if text.startswith("["):
        end = text.find("]")
        if end > 1:
            host = text[1:end]
            return str(ipaddress.ip_address(host))
    if ":" in text and text.count(":") == 1:
        host = text.rsplit(":", 1)[0]
        return str(ipaddress.ip_address(host))
    return str(ipaddress.ip_address(text))


def build_proxy_map(plane: ControlPlane) -> dict[str, dict]:
    """Map FRP proxy_name → published service metadata from SQLite."""
    mapping: dict[str, dict] = {}
    collisions: dict[str, list] = {}
    try:
        from drlink_v24_runtime import remote_service_proxy_id
    except Exception:
        remote_service_proxy_id = None
    # One JOIN replaces the former per-client / per-service / per-meta lookups (1 + C + 2S queries). Rows come
    # from the same read snapshot and keep the legacy iteration order: clients by rowid, then each client's
    # unreleased services by name (the UNIQUE(client_id, name) index order the per-client query used).
    # remote_service_meta.service_id is its PRIMARY KEY, so the LEFT JOIN yields at most one meta row.
    for svc in plane.conn.execute(
        "SELECT c.id AS _client_id, c.hostname AS _client_hostname, c.label AS _client_label, p.*, "
        "m.service_id AS _meta_service_id, m.destination_name AS _meta_destination_name, "
        "m.destination_client_id AS _meta_destination_client_id, m.service_object_id AS _meta_service_object_id "
        "FROM clients c JOIN published_services p ON p.client_id = c.id AND p.released = 0 "
        "LEFT JOIN remote_service_meta m ON m.service_id = p.id "
        "ORDER BY c.rowid, p.name"
    ):
        hostname = svc["_client_hostname"] or ""
        mid = svc["_client_id"]
        label = svc["_client_label"] or ""
        # v2.4 Remote Services use stable rs-<name> runtime ids; enrollment
        # services keep their historical id (== published name).
        historical_sid = str(svc["name"]).strip().lower()
        sid = historical_sid
        has_meta = svc["_meta_service_id"] is not None
        if has_meta and remote_service_proxy_id is not None:
            sid = remote_service_proxy_id(svc["name"])
        name = expected_proxy_name(hostname, mid, sid)
        entry = {
            "client_id": mid,
            "service_id": sid,
            "public_port": svc["public_port"],
            "client_label": label,
            "hostname": hostname,
            # The legacy/public TCP policy lane must never grant FQDN intent.
            # A future qualified internal lane needs an explicit admission
            # contract; a generic enabled bit is not that contract.
            "enabled": bool(svc["enabled"]) and not (
                "publication_mode" in svc.keys() and svc["publication_mode"] == "fqdn"),
            "target_mode": svc["target_mode"],
            "target_host": svc["target_host"],
            "target_port": int(svc["target_port"] or 0),
            "service_type": svc["service_type"],
            "protocol": "tcp",
            "published_id": svc["id"],
            "destination_name": str(svc["_meta_destination_name"] or "") if has_meta else "",
            "destination_client_id": (
                str(svc["_meta_destination_client_id"] or "").strip() or None if has_meta else None
            ),
            "service_object_id": svc["_meta_service_object_id"] if has_meta else None,
            "has_remote_meta": has_meta,
        }
        names = [name]
        # Zero-Touch/enrollment agents may still be running the historical
        # published-service proxy id when runtime metadata is attached after
        # enrollment. Authorize that exact identity as an alias of the same
        # authoritative service; policy evaluation remains identical.
        if has_meta and historical_sid != sid:
            names.append(expected_proxy_name(hostname, mid, historical_sid))
        for proxy_name in names:
            if proxy_name in mapping or proxy_name in collisions:
                collisions.setdefault(proxy_name, [mapping.pop(proxy_name, None)]).append(entry)
                continue
            mapping[proxy_name] = entry
    if collisions:
        owners = []
        for name, entries in sorted(collisions.items()):
            parts = []
            for e in entries:
                if not e:
                    continue
                parts.append("%s/%s" % (e.get("client_id"), e.get("service_id")))
            owners.append("%s => %s" % (name, ", ".join(parts)))
        raise ControlPlaneError(
            "derived proxy name collision (fail closed): %s" % "; ".join(owners)
        )
    return mapping


def _destination_for_service(plane: ControlPlane, mapped: dict) -> str:
    mode = str(mapped.get("target_mode") or "self").lower()
    if mode == "routed":
        return str(mapped.get("target_host") or "")
    # SELF: policy identity is the Managed Host, never the backend loopback.
    try:
        from drlink_upgrade_reconcile import managed_host_policy_name

        name = managed_host_policy_name(plane, mapped["client_id"])
        if name:
            return name
    except Exception:
        ep = plane.conn.execute(
            "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id = o.id "
            "WHERE e.client_id = ?",
            (mapped["client_id"],),
        ).fetchone()
        if ep and str(ep["name"] or "").strip():
            return ep["name"]
        client = plane.conn.execute(
            "SELECT label, hostname FROM clients WHERE id = ?",
            (mapped["client_id"],),
        ).fetchone()
        if client:
            for candidate in (client["label"], client["hostname"]):
                text = str(candidate or "").strip()
                if text and text not in ("127.0.0.1", "::1", "localhost"):
                    return text
    # Fail closed: empty destination denies rather than silently becoming loopback.
    return ""


@coherent_read
def authorize_remote(
    plane: ControlPlane,
    *,
    proxy_name: str,
    source_ip: str,
    validated_revision: Optional[int] = None,
    expected_fixture_binding: Optional[dict] = None,
    expected_relay_binding: Optional[dict] = None,
    verified_public_relay_lease: Optional[dict] = None,
    restart_callback: Optional[tuple] = None,
) -> dict:
    """Authorize an inbound NewUserConn using canonical Remote Access rules.

    validated_revision is passed only by a caller that already ran the full
    integrity/foreign-key scan for this exact DB state (see the access plugin's
    PolicyCache). The request's own connection still re-reads the revision and
    every plane generation and fails closed on any mismatch. Without it the
    complete scan runs, as before.
    """
    gen = generation_status(plane, "remote", validated_revision=validated_revision)
    result = {
        "timestamp": None,
        "client_id": None,
        "client_label": None,
        "service_id": None,
        "public_port": None,
        "source_ip": None,
        "decision": DECISION_DENY,
        "reason": REASON_AUTHORIZATION_ERROR,
        "proxy_name": proxy_name,
        "policy_generation": gen.get("generation"),
        "db_revision": gen.get("revision"),
    }
    try:
        result["source_ip"] = parse_remote_addr(source_ip)
    except Exception:
        try:
            result["source_ip"] = str(ipaddress.ip_address(str(source_ip).strip()))
        except Exception:
            result["reason"] = REASON_AUTHORIZATION_ERROR
            return result

    if not gen["healthy"]:
        result["reason"] = REASON_GENERATION_MISMATCH if gen["mismatch"] else REASON_DB_UNAVAILABLE
        return result

    restart_publication=None
    try:
        # The sticky hold still dominates ordinary maps. Only a current
        # installed callback from the exact selected native process may
        # establish a candidate binding for the canonical policy evaluator.
        from frp_frontend import port_rollback_candidate_fenced,current_restart_serving_publication
        if port_rollback_candidate_fenced(plane,proxy_name):
            if (not isinstance(restart_callback,tuple) or len(restart_callback)!=2
                    or expected_relay_binding is not None or expected_fixture_binding is not None
                    or verified_public_relay_lease is not None):
                result["reason"]="PORT_ROLLBACK_CANDIDATE_NOT_ACTIVE"
                return result
            content,connection=restart_callback
            if parse_remote_addr(content.get("remote_addr"))!=result["source_ip"]:
                raise ValueError("restart serving callback source changed")
            restart_publication=current_restart_serving_publication(plane,proxy_name,content,connection)
            candidates=[v for v in build_proxy_map(plane).values() if v["published_id"]==restart_publication]
            if not candidates or not all(item==candidates[0] for item in candidates) or not candidates[0]["enabled"]:
                raise ValueError("restart serving canonical policy projection changed")
            mapped=candidates[0]
        else:
            mapped = build_proxy_map(plane).get(proxy_name)
    except ControlPlaneError as exc:
        result["reason"] = str(exc)
        return result
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,AttributeError):
        result["reason"]=REASON_AUTHORIZATION_ERROR
        return result

    if mapped is None:
        result["reason"] = REASON_UNMAPPED_PROXY
        return result

    public_web_admitted=False
    if verified_public_relay_lease is not None and expected_relay_binding is None:
        result["reason"]="RELAY_SESSION_BINDING_MISMATCH"
        return result
    if expected_relay_binding is not None:
        # A private native callback carries an additional exact route binding.
        # It is never an activation grant. Keep pending FQDN deny in the common
        # map and use the same canonical Remote Access evaluator.
        try:
            from drlink_upgrade_reconcile import resolve_authoritative_remote_target
            from drlink_mgmt_sync import pending_web_service_review, pending_web_destination_review
            binding=expected_relay_binding
            if expected_fixture_binding is not None or not isinstance(binding,dict):
                raise ValueError("ambiguous relay scope")
            if verified_public_relay_lease is not None:
                from frp_frontend import web_relay_policy_route
                binding=web_relay_policy_route(verified_public_relay_lease,binding)
            publication=plane.conn.execute(
                "SELECT * FROM published_services WHERE id=? AND released=0",
                (mapped["published_id"],)).fetchone()
            epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
            # A parallel Port migration can enter only through the exact
            # installed public lease proof, not through an ordinary callback
            # or a qualification binding. The legacy policy lane is unchanged.
            parallel=False
            if publication is not None and publication["publication_mode"]=="port":
                from frp_frontend import _port_web_migrations
                parallel=(verified_public_relay_lease is not None
                          and publication["id"] in _port_web_migrations(plane))
            if (publication is None or (not parallel and (
                    publication["publication_mode"]!="fqdn" or publication["public_port"] is not None))
                    or epoch is None
                    or binding.get("server_epoch")!=epoch[0]
                    or binding.get("publication_id")!=mapped["published_id"]
                    or binding.get("generation")!=int(publication["row_version"])
                    or binding.get("owner_id")!=mapped["client_id"]
                    or binding.get("proxy_name")!=proxy_name
                    or any(binding.get(k)!=mapped[k] for k in ("target_mode","target_host","target_port"))):
                raise ValueError("relay route binding mismatch")
            obj=plane.conn.execute("SELECT name FROM service_objects WHERE id=?",
                                   (mapped["service_object_id"],)).fetchone()
            if obj is None:
                raise ValueError("relay Service Object unavailable")
            target=resolve_authoritative_remote_target(plane,destination=mapped["destination_name"],
                owner_client_id=mapped["client_id"],service_name=obj[0])
            review={"service":pending_web_service_review(target["service_object"]),
                    "destination":pending_web_destination_review(plane,mapped["client_id"],
                        mapped["destination_name"],resolved=target)}
            from frp_frontend import _web_ingress_digest
            if _web_ingress_digest(review)!=binding.get("selector_digest"):
                raise ValueError("relay selector changed")
            if verified_public_relay_lease is not None:
                from frp_frontend import assert_current_public_web_admission
                public_web_admitted=assert_current_public_web_admission(
                    plane,binding,verified_public_relay_lease) is True
                if not public_web_admitted:
                    raise ValueError("public Web activation proof unavailable")
        except Exception:
            result["reason"]="RELAY_SESSION_BINDING_MISMATCH"
            return result

    if expected_fixture_binding is not None:
        # Additional restriction only; never grants a pending service or
        # replaces canonical ordered Remote Access evaluation.
        row = plane.conn.execute("SELECT row_version FROM published_services WHERE id=?",
                                 (mapped["published_id"],)).fetchone()
        epoch = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
        if (not isinstance(expected_fixture_binding,dict)
                or mapped["published_id"] != expected_fixture_binding.get("publication_id")
                or mapped["client_id"] != expected_fixture_binding.get("owner_id")
                or proxy_name != expected_fixture_binding.get("proxy_name")
                or row is None or int(row[0]) != expected_fixture_binding.get("generation")
                or epoch is None or epoch[0] != expected_fixture_binding.get("server_epoch")
                or mapped["target_mode"] != expected_fixture_binding.get("target_mode")
                or mapped["target_host"] != expected_fixture_binding.get("target_host")
                or mapped["target_port"] != expected_fixture_binding.get("target_port")
                or (mapped["public_port"] is not None and mapped["public_port"] != expected_fixture_binding.get("relay_port"))):
            result["reason"] = "RELAY_FIXTURE_BINDING_MISMATCH"
            return result

    result["client_id"] = mapped["client_id"]
    result["service_id"] = mapped["service_id"]
    result["public_port"] = mapped.get("public_port")
    result["client_label"] = mapped.get("client_label") or None

    if not public_web_admitted:
        try:
            from frp_frontend import port_web_legacy_fenced
            if restart_publication!=mapped["published_id"] and port_web_legacy_fenced(plane,mapped["published_id"]):
                result["reason"]="PORT_MIGRATION_LEGACY_FENCED"
                return result
        except (ValueError,TypeError,KeyError):
            result["reason"]=REASON_AUTHORIZATION_ERROR
            return result

    if not mapped.get("enabled", True) and not public_web_admitted:
        result["reason"] = REASON_SERVICE_DISABLED
        return result

    # Fail closed when published connectivity diverges from authoritative refs.
    if mapped.get("has_remote_meta"):
        try:
            from drlink_upgrade_reconcile import server_target_projection_reason

            pub = plane.conn.execute(
                "SELECT * FROM published_services WHERE id = ?",
                (mapped.get("published_id"),),
            ).fetchone()
            meta = plane.conn.execute(
                "SELECT * FROM remote_service_meta WHERE service_id = ?",
                (mapped.get("published_id"),),
            ).fetchone()
            mismatch = server_target_projection_reason(plane, pub, meta)
            if mismatch:
                result["destination"] = mapped.get("target_host") or ""
                result["reason"] = "AUTHORITATIVE_TARGET_MISMATCH"
                result["mismatch"] = mismatch
                return result
        except Exception:
            # Authorization must not fail open on projection helper errors.
            result["reason"] = REASON_AUTHORIZATION_ERROR
            return result

    dest = _destination_for_service(plane, mapped)
    result["destination"] = dest
    port = int(mapped.get("target_port") or 0)
    proto = "tcp"
    evaluation = plane.evaluate_remote_access(result["source_ip"], dest, proto, port)
    action = str(evaluation.get("action") or DECISION_DENY).upper()
    if action != DECISION_ALLOW:
        _observe_lapsed(lambda: plane.observe_lapsed_remote_denial(result["source_ip"], dest, proto, port))
    result["decision"] = DECISION_ALLOW if action == DECISION_ALLOW else DECISION_DENY
    if evaluation.get("implicit") and action != DECISION_ALLOW:
        result["reason"] = REASON_IMPLICIT_DENY
    elif action == DECISION_ALLOW:
        result["reason"] = evaluation.get("reason") or "REMOTE_ACCESS_ALLOW"
    else:
        result["reason"] = evaluation.get("reason") or REASON_POLICY_DENY
    result["evaluation"] = {
        "winner": evaluation.get("winner"),
        "implicit": evaluation.get("implicit"),
        "published": evaluation.get("published"),
    }
    return result


@coherent_read
def authorize_internet(
    plane: ControlPlane,
    *,
    source_ip: str,
    hostname: str,
    port: int,
    protocol: str,
    candidate_ips: Optional[list[str]] = None,
    validated_revision: Optional[int] = None,
    admitted: bool = False,
) -> dict:
    """Authorize outbound Internet Access using canonical ordered rules.

    ``admitted=True`` re-authorizes a session that was already admitted: Rule
    expiry is admission-only (drlink_rule_expiry), so a lapsed expiry does not
    end it, while a disabled, removed or changed Rule still does.

    When ``candidate_ips`` is provided (runtime path), policy is evaluated at
    candidate granularity and only authorized candidates may be connected.
    Direct IP literals must be authorized by explicit Host/CIDR selectors.
    """
    gen = generation_status(plane, "internet", validated_revision=validated_revision)
    base = {
        "source_ip": source_ip,
        "hostname": hostname,
        "port": int(port),
        "protocol": str(protocol).lower(),
        "decision": DECISION_DENY,
        "reason": REASON_AUTHORIZATION_ERROR,
        "policy_generation": gen.get("generation"),
        "db_revision": gen.get("revision"),
        "is_ip_literal": False,
        "candidate_ips": [],
        "authorized_candidates": [],
        "candidate_results": [],
        "ambiguous_managed_source_rules": [],
    }
    if not gen["healthy"]:
        base["reason"] = REASON_GENERATION_MISMATCH if gen["mismatch"] else REASON_DB_UNAVAILABLE
        return base
    try:
        src = str(ipaddress.ip_address(str(source_ip).strip()))
    except ValueError:
        try:
            src = parse_remote_addr(source_ip)
        except Exception:
            base["reason"] = REASON_AUTHORIZATION_ERROR
            return base
    evaluation = plane.evaluate_internet_access(
        src,
        hostname,
        int(port),
        protocol,
        candidate_ips=candidate_ips,
        _ignore_expiry=admitted,
    )
    action = str(evaluation.get("action") or DECISION_DENY).upper()
    if action != DECISION_ALLOW and not admitted:
        _observe_lapsed(
            lambda: plane.observe_lapsed_internet_denial(src, hostname, int(port), protocol, candidate_ips=candidate_ips)
        )
    base["source_ip"] = src
    base["hostname"] = evaluation.get("destination") or hostname
    base["is_ip_literal"] = bool(evaluation.get("is_ip_literal"))
    base["candidate_ips"] = list(evaluation.get("candidate_ips") or [])
    base["authorized_candidates"] = list(evaluation.get("authorized_candidates") or [])
    base["candidate_results"] = list(evaluation.get("candidate_results") or [])
    base["ambiguous_managed_source_rules"] = list(
        evaluation.get("ambiguous_managed_source_rules") or []
    )
    # Candidate evaluation is fail-closed: an ALLOW decision is usable only
    # when policy produced an explicit authorized candidate set. Internet
    # Access never widens No Policy / disabled / invalid state into candidates.
    if candidate_ips is not None or evaluation.get("is_ip_literal"):
        if action == DECISION_ALLOW and not base["authorized_candidates"]:
            action = DECISION_DENY
    base["decision"] = DECISION_ALLOW if action == DECISION_ALLOW else DECISION_DENY
    if action != DECISION_ALLOW and base["ambiguous_managed_source_rules"]:
        base["reason"] = evaluation.get("reason") or REASON_POLICY_DENY
    elif evaluation.get("implicit") and action != DECISION_ALLOW:
        base["reason"] = REASON_IMPLICIT_DENY
    elif action == DECISION_ALLOW:
        base["reason"] = evaluation.get("reason") or "INTERNET_ACCESS_ALLOW"
    else:
        base["reason"] = evaluation.get("reason") or REASON_POLICY_DENY
    if evaluation.get("winner"):
        base["rule_name"] = evaluation["winner"].get("name")
        base["rule_position"] = evaluation["winner"].get("display_position")
    return base


def list_enabled_fixed_tcp(plane: ControlPlane) -> dict[str, dict]:
    """Return {id: {name, listen_addr, listen_port, dest_host, dest_port, enabled}}."""
    out = {}
    for row in plane.conn.execute("SELECT * FROM fixed_tcp"):
        if not row["enabled"]:
            continue
        if row["listen_port"] is None:
            continue
        out[row["id"]] = {
            "id": row["id"],
            "name": row["name"],
            "listen_addr": "0.0.0.0",
            "listen_port": int(row["listen_port"]),
            "dest_host": row["dest_host"] or "",
            "dest_port": int(row["dest_port"] or 0),
            "enabled": True,
        }
    return out


@coherent_read
def authorize_fixed_tcp(
    plane: ControlPlane,
    *,
    relay_id: str,
    source_ip: str,
    validated_revision: Optional[int] = None,
    admitted: bool = False,
    candidate_ips: Optional[list[str]] = None,
) -> dict:
    gen = generation_status(plane, "internet", validated_revision=validated_revision)
    result = {
        "source_ip": source_ip,
        "relay_id": relay_id,
        "decision": DECISION_DENY,
        "reason": REASON_AUTHORIZATION_ERROR,
        "policy_generation": gen.get("generation"),
        "db_revision": gen.get("revision"),
        "hostname": None,
        "port": None,
        "relay_name": None,
        "authorized_candidates": [],
    }
    if not gen["healthy"]:
        result["reason"] = REASON_GENERATION_MISMATCH if gen["mismatch"] else REASON_DB_UNAVAILABLE
        return result
    row = plane.conn.execute("SELECT * FROM fixed_tcp WHERE id = ?", (relay_id,)).fetchone()
    if row is None:
        # Allow name lookup for tests/tools
        row = plane.conn.execute(
            "SELECT * FROM fixed_tcp WHERE name = ? COLLATE NOCASE", (relay_id,)
        ).fetchone()
    if row is None:
        result["reason"] = REASON_RELAY_MISSING
        return result
    result["relay_id"] = row["id"]
    result["relay_name"] = row["name"]
    hostname = row["dest_host"] or ""
    # Authoritative destination Object wins over the stored snapshot.
    dest_obj_id = row["destination_object_id"]
    if dest_obj_id:
        vals = [
            str(v).strip()
            for v in plane._object_values(dest_obj_id)
            if str(v or "").strip()
        ]
        if not vals:
            result["reason"] = REASON_AUTHORIZATION_ERROR
            return result
        hostname = vals[0]
        if str(row["dest_host"] or "").strip() != hostname:
            try:
                with plane.batch():
                    plane.conn.execute(
                        "UPDATE fixed_tcp SET dest_host = ?, row_version = row_version + 1, "
                        "updated_at = ? WHERE id = ?",
                        (hostname, utc_now_iso(), row["id"]),
                    )
            except Exception as exc:
                logging.getLogger("drlink.runtime_policy").warning(
                    "fixed TCP destination snapshot refresh failed (%s); authorization still uses the canonical Object",
                    type(exc).__name__,
                )
                pass
    result["hostname"] = hostname
    result["port"] = int(row["dest_port"] or 0)
    if not row["enabled"]:
        result["reason"] = REASON_RELAY_DISABLED
        return result
    if not result["hostname"] or not result["port"]:
        result["reason"] = REASON_AUTHORIZATION_ERROR
        return result
    policy = authorize_internet(
        plane,
        source_ip=source_ip,
        hostname=result["hostname"],
        port=result["port"],
        protocol="tcp",
        candidate_ips=candidate_ips,
        validated_revision=validated_revision,
        admitted=admitted,
    )
    result["authorized_candidates"] = list(policy.get("authorized_candidates") or [])
    result["decision"] = policy["decision"]
    result["reason"] = policy["reason"]
    result["policy_generation"] = policy.get("policy_generation")
    result["db_revision"] = policy.get("db_revision")
    result["rule_name"] = policy.get("rule_name")
    return result


@contextmanager
def allocator_retirement(root, client_id: str, owned_ports: list):
    """Retire allocator identity under its native lock with inverse evidence.

    The caller holds this context across its SQLite mutation and activation.
    Any failed mutation restores the original runtime bytes before the lock
    is released. No other client, group definition or reservation is removed.
    """
    import frp_client_registry as registry
    from frp_control_locks import ExclusiveFileLock, durable_replace
    base = Path(root or '/')
    cfg_path = base / 'etc/drlink/config.json'
    try:
        cfg = json.loads(cfg_path.read_text()) if cfg_path.is_file() else {}
    except (OSError, ValueError) as exc:
        raise ControlPlaneError('Server configuration is unreadable; Managed Host retirement was not applied.') from exc
    if not isinstance(cfg, dict):
        raise ControlPlaneError('Server configuration is invalid; Managed Host retirement was not applied.')
    raw = str(cfg.get('registry_file') or '')
    if raw:
        path = Path(raw)
        if base != Path('/') and path != base and base not in path.parents:
            path = base / raw.lstrip('/')
    else:
        path = base / 'var/lib/drlink/runtime/client-inventory.json'
        legacy = base / 'var/lib/drlink/registry.json'
        if not path.is_file() and legacy.is_file():
            path = legacy
    if not path.is_file():
        yield lambda: None
        return
    with ExclusiveFileLock(path.parent / 'registry.lock', timeout=15):
        original = path.read_bytes()
        try:
            state = json.loads(original)
        except ValueError as exc:
            raise ControlPlaneError('Allocator inventory is unreadable; Managed Host retirement was not applied.') from exc
        if not isinstance(state, dict) or state.get('schema_version') != 2 or not isinstance(state.get('clients'), dict) or not isinstance(state.get('reserved'), list):
            raise ControlPlaneError('Allocator inventory is invalid; Managed Host retirement was not applied.')
        changed = False
        def retire():
            nonlocal changed
            removed = state['clients'].pop(client_id, None)
            ports = set(int(port) for port in owned_ports)
            if isinstance(removed, dict):
                for service in (removed.get('services') or {}).values():
                    if isinstance(service, dict) and service.get('remote_port') is not None:
                        ports.add(int(service['remote_port']))
            surviving = set()
            for client in state['clients'].values():
                for service in (client.get('services') or {}).values():
                    if isinstance(service, dict) and service.get('remote_port') is not None:
                        surviving.add(int(service['remote_port']))
            state['reserved'] = [port for port in state['reserved'] if int(port) not in ports or int(port) in surviving]
            changed = True
            registry.atomic_write_json(path, state)
        try:
            yield retire
        except BaseException:
            if changed:
                fd, temporary = tempfile.mkstemp(prefix=path.name + '.rollback-', dir=str(path.parent))
                try:
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(original)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(temporary, 0o600)
                    durable_replace(temporary, path)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
            raise


def sync_enrolled_client(
    plane: ControlPlane,
    *,
    client_id: str,
    hostname: str = "",
    label: str = "",
    description: str = "",
    services: Optional[dict] = None,
    addresses: Optional[list] = None,
    connected: bool = True,
    before_commit=None,
) -> dict:
    """Upsert Client + Managed Endpoint + Published Services after real enrollment.

    Registry JSON must not remain an independent authority; callers should treat
    this SQLite write as the durable inventory commit for the enrollment.
    """
    # Join the existing ControlPlane mutation transaction. All nested
    # enrollment publications, client/endpoint objects and owner-group
    # extension must commit together, with one runtime generation.
    if not plane._batch_mode:
        def write():
            # The re-entrant batch scope joins the mutation transaction and
            # restores the previous scope on every path.
            with plane.batch():
                return sync_enrolled_client(
                    plane, client_id=client_id, hostname=hostname, label=label,
                    description=description, services=services, addresses=addresses,
                    connected=connected, before_commit=before_commit)
        return plane._mutate("sync authenticated enrollment " + client_id,
                             "synchronize enrolled client and publications", write)

    addresses = addresses or []
    if hostname and not any(a.get("address") == hostname for a in addresses):
        # hostname may be non-IP; only seed IP-looking observed addresses
        try:
            ipaddress.ip_address(hostname)
            addresses = list(addresses) + [{"address": hostname, "active": True}]
        except ValueError:
            pass

    public_label = (label or hostname or "").strip() or None
    plane.upsert_client(
        client_id,
        label=public_label,
        description=description or None,
        hostname=hostname or None,
        connected=connected,
        addresses=addresses or None,
    )

    services = services or {}
    for sid, svc in services.items():
        if not isinstance(svc, dict):
            continue
        try:
            from drlink_upgrade_reconcile import is_v24_runtime_projection

            if is_v24_runtime_projection(sid, svc, plane=plane, client_id=client_id):
                continue
        except Exception as exc:
            if bool(svc.get("v24_remote_service")) or str(sid).startswith("rs-"):
                continue
            raise ControlPlaneError(
                "Could not determine whether enrolled service %s is a v2.4 projection." % sid
            ) from exc
        enabled = bool(svc.get("enabled", True))
        local_ip = str(svc.get("local_ip") or "127.0.0.1")
        local_port = int(svc.get("local_port") or 0)
        remote_port = svc.get("remote_port")
        preset = str(svc.get("preset") or svc.get("service_type") or "tcp").lower()
        stype = preset if preset in ("ssh", "http", "https", "tcp") else "tcp"
        import drlink_v24 as v24
        explicit_target = (svc.get("target_host")
                           if str(svc.get("target_mode") or "").lower() == "routed"
                           else None) or local_ip
        target_host, target_object = v24.ensure_enrolled_destination_object(plane, explicit_target)
        mode = "routed" if target_object else "self"
        service_name = str(sid).strip().lower()
        service_object = v24.ensure_enrolled_service_object(
            plane, stype, local_port or (22 if stype == 'ssh' else 0))
        plane.set_published_service(
            client_id,
            service_name,
            service_type=stype,
            target_mode=mode,
            target_host=target_host,
            target_port=local_port or (22 if stype == "ssh" else 0) or None,
            enabled=enabled,
            public_port=int(remote_port) if remote_port is not None else None,
            from_preset=preset if preset in ("ssh", "http", "https", "tcp") else None,
        )
        if not enabled:
            plane.set_published_service_enabled(client_id, service_name, False)
        pub = plane.conn.execute(
            "SELECT id, enabled, public_port, target_host, target_port, target_mode "
            "FROM published_services "
            "WHERE client_id = ? AND name = ? AND released = 0",
            (client_id, service_name),
        ).fetchone()
        if pub is not None:
            meta = plane.conn.execute(
                "SELECT * FROM remote_service_meta WHERE service_id = ?",
                (pub["id"],),
            ).fetchone()
            if meta is None:
                pub_enabled = bool(pub["enabled"])
                with plane.batch():
                    plane.conn.execute(
                        "INSERT INTO remote_service_meta"
                        "(service_id, status, pool_class, service_object_id, destination_name, destination_client_id, "
                        "pending_allocation, delete_pending, reason) "
                        "VALUES (?, ?, 'normal', ?, ?, ?, ?, 0, ?)",
                        (
                            pub["id"],
                            "DISABLED" if not pub_enabled else "DEGRADED",
                            service_object['id'],
                            target_object or 'this-host',
                            None if target_object else client_id,
                            0 if pub["public_port"] is not None else 1,
                            "" if not pub_enabled else "Runtime activation pending.",
                        ),
                    )
            elif target_object:
                # Preserve the original endpoint and only migrate a verified
                # enrollment self alias, never an operator-selected target.
                originally_self = (
                    str(meta["destination_name"] or "").lower()
                    in ("this-host", "this_host", "self", hostname.lower())
                    and str(meta["destination_client_id"] or "") == str(client_id)
                )
                exact_signed_target = (
                    str(pub["target_host"] or "") == target_host
                    and int(pub["target_port"] or 0) == int(local_port)
                )
                if originally_self and exact_signed_target:
                    with plane.batch():
                        current_pub = plane.conn.execute(
                            "SELECT * FROM published_services WHERE id=? AND client_id=? AND released=0",
                            (pub["id"], client_id),
                        ).fetchone()
                        current_meta = plane.conn.execute(
                            "SELECT * FROM remote_service_meta WHERE service_id=?",
                            (pub["id"],),
                        ).fetchone()
                        if current_pub is not None and current_meta is not None:
                            current_self = (
                                str(current_meta["destination_name"] or "").lower()
                                in ("this-host", "this_host", "self", hostname.lower())
                                and str(current_meta["destination_client_id"] or "") == str(client_id)
                            )
                            current_signed_target = (
                                str(current_pub["target_host"] or "") == target_host
                                and int(current_pub["target_port"] or 0) == int(local_port)
                            )
                            if current_self and current_signed_target:
                                next_status = "DEGRADED" if current_pub["enabled"] else "DISABLED"
                                _transitions.transition(
                                    plane.conn, "remote_service_meta", pub["id"],
                                    frm=str(current_meta["status"] or "").upper(),
                                    frm_reason=str(current_meta["reason"] or ""),
                                    to=next_status,
                                    reason="Runtime activation pending." if current_pub["enabled"] else "",
                                    updates={"destination_name": target_object,
                                             "destination_client_id": None,
                                             "runtime_verified": 0},
                                )
                                plane.conn.execute(
                                    "UPDATE published_services SET target_mode='routed', updated_at=? "
                                    "WHERE id=? AND client_id=? AND released=0",
                                    (utc_now_iso(), pub["id"], client_id))
    # Only the authenticated enrollment hook extends an already operator-
    # approved OAuth owner's scope. Other identities gain no implicit access.
    from drlink_v24 import enroll_managed_host_in_owner_mcp_access
    enroll_managed_host_in_owner_mcp_access(plane, client_id)
    if before_commit is not None:
        before_commit()
    return {"client_id": client_id, "services": len(services)}


class ControlPlaneCache:
    """Thread-safe ControlPlane handle with revision/generation fingerprinting."""

    def __init__(self, config_path: Path, access_plane: Optional[str] = None):
        """``access_plane`` names the one plane this process enforces; None judges all of them."""
        self.config_path = Path(config_path)
        self.access_plane = access_plane
        self.lock = threading.RLock()
        self.cfg: dict = {}
        self.plane: Optional[ControlPlane] = None
        self.load_error: Optional[str] = "not loaded"
        self.fingerprint: Optional[tuple] = None
        self.db_identity: Optional[tuple] = None
        self.reload(force=True)

    def _close_cached_plane(self) -> None:
        if self.plane is not None:
            try:
                self.plane.close()
            except Exception as exc:
                logging.getLogger("drlink.runtime_policy").warning(
                    "cached ControlPlane close failed (%s)", type(exc).__name__
                )
                pass
        self.plane = None
        self.db_identity = None

    def _fingerprint(self, plane: ControlPlane) -> tuple:
        return self._coherent_fingerprint(plane, self.access_plane)

    def _verified_state(self, plane: ControlPlane) -> dict:
        if self.access_plane is None:
            return plane.status()
        return generation_status(plane, self.access_plane)

    @staticmethod
    @coherent_read
    def _coherent_fingerprint(plane: ControlPlane, access_plane: Optional[str] = None) -> tuple:
        # This is only a change detector.  Calling status() here performs a
        # full SQLite integrity/foreign-key scan even when the database is
        # unchanged; NewUserConn authorization immediately performs its own
        # fail-closed status() on the request-private connection.  Keep this
        # path lightweight, while reload() still verifies all that a decision
        # reads whenever the fingerprint changes (and for every forced reload).
        revision = plane.current_revision()
        mismatch = False
        for row in plane.conn.execute(
            "SELECT plane, generation, status FROM runtime_generations"
        ):
            if access_plane is not None and row["plane"] != access_plane:
                continue
            if row["status"] == "mismatch" or (
                row["status"] == "active" and row["generation"] != revision
            ):
                mismatch = True
                break
        db = db_path(plane.root)
        try:
            stat = db.stat()
            db_fp = (stat.st_ino, stat.st_size, getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1e9)))
        except OSError:
            db_fp = (None, None, None)
        # SQLite WAL commits can change authoritative policy rows without
        # changing the main drlink.db inode/size/mtime or config revision.
        # A long-lived read-only connection observes commits via data_version,
        # forcing verification even for same-revision external writes.
        db_data_version = int(plane.conn.execute("PRAGMA data_version").fetchone()[0])
        return (revision, mismatch, db_fp, str(db), db_data_version)

    def reload(self, force: bool = False) -> None:
        with self.lock:
            try:
                self.cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
            except Exception as exc:
                self.load_error = "config unreadable: %s" % exc
                self._close_cached_plane()
                return
            try:
                root = root_from_cfg(self.cfg)
                db = db_path(root)
                if not db.is_file():
                    self._close_cached_plane()
                    self.load_error = "control DB missing"
                    self.plane = None
                    self.fingerprint = None
                    return
                stat = db.stat()
                identity = (str(db), stat.st_dev, stat.st_ino)
                if self.plane is None or force or identity != self.db_identity:
                    self._close_cached_plane()
                    # Packet authorization only reads the already-migrated DB.
                    # Explicit RO avoids SQLite's RW -> RO fallback under a
                    # hardened service mount, whose unmatched deferred-close
                    # descriptors accumulate beside this long-lived plane.
                    self.plane = ControlPlane(root, read_only=True, expiry_relay=_expiry_relay_for(root))
                    self.db_identity = identity
                fp = self._fingerprint(self.plane)
                if not force and fp == self.fingerprint and self.load_error is None:
                    return
                st = self._verified_state(self.plane)
                if not st.get("db_healthy"):
                    self.load_error = "control DB unhealthy"
                    self.fingerprint = fp
                    return
                if st.get("mismatch"):
                    self.load_error = "runtime generation mismatch"
                    self.fingerprint = fp
                    return
                self.fingerprint = fp
                self.load_error = None
            except (ControlPlaneError, SchemaTooNewError, DatabaseCorruptError) as exc:
                self.load_error = str(exc)
                self._close_cached_plane()
            except Exception as exc:
                self.load_error = str(exc)
                self._close_cached_plane()

    def snapshot(self) -> tuple[Optional[ControlPlane], Optional[str], dict]:
        with self.lock:
            self.reload(force=False)
            return self.plane, self.load_error, dict(self.cfg)

    def open_isolated(self) -> tuple[Optional[ControlPlane], Optional[str], dict]:
        """Open a request-private ControlPlane. The caller must close it.

        The cached connection is used only while self.lock is held. Threaded
        NewUserConn workers must not share that connection: SQLite raises
        InterfaceError / IndexError under concurrent use even when
        check_same_thread is false.
        """
        with self.lock:
            self.reload(force=False)
            cfg = dict(self.cfg)
            load_error = self.load_error
            root = self.plane.root if self.plane is not None else None
        if load_error is not None or root is None:
            return None, load_error or "control DB unavailable", cfg
        _ISOLATED_CONN_LOCK.acquire()
        conn = None
        try:
            plane = ControlPlane(root, read_only=True, expiry_relay=_expiry_relay_for(root))
            conn = plane.conn
            # Pin the request snapshot before checking its generation. A
            # concurrent healthy commit is not an authorization failure merely
            # because the shared cache validated the preceding revision.
            conn.execute("BEGIN")
            revision = plane.current_revision()
            if self.fingerprint is None or revision != int(self.fingerprint[0]):
                status = self._verified_state(plane)
                if not status.get("db_healthy") or status.get("mismatch"):
                    raise ControlPlaneError("control DB unhealthy or runtime generation mismatch")
            plane._validated_revision = revision
        except Exception as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception as close_exc:
                    logging.getLogger("drlink.runtime_policy").warning(
                        "isolated ControlPlane close failed (%s)", type(close_exc).__name__
                    )
                    pass
            _release_isolated_conn_lock()
            return None, str(exc), cfg
        plane._release_isolated_conn_lock = _release_isolated_conn_lock
        return plane, None, cfg

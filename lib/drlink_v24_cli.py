#!/usr/bin/env python3
"""Public CLI handlers for the v2.4 canonical command surface."""
from __future__ import annotations

import sys
from typing import Optional

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import drlink_v24 as v24
import drlink_v30_cli as v30cli

try:
    import frp_server_config as _scfg
except ImportError:  # pragma: no cover
    _scfg = None


def _presence_word(connectivity: str) -> str:
    return {"connected": "Connected", "stale": "Stale"}.get(connectivity, "Disconnected")


def _public_endpoint_host(plane: ControlPlane, stored: str = "") -> str:
    stored = str(stored or "").strip()
    if stored and stored not in ("drlink.local", "localhost"):
        return stored
    if _scfg is not None:
        resolved = _scfg.resolve_public_endpoint_host(root=getattr(plane, "root", None), fallback="")
        if resolved:
            return resolved
    return stored or "pending"


SERVER_ONLY = frozenset(
    {
        "network-object",
        "network-objects",
        "network-group",
        "network-groups",
        "service-object",
        "service-objects",
        "service-group",
        "service-groups",
        "permission-object",
        "permission-objects",
        "permission-group",
        "permission-groups",
        "remote-access",
        "internet-access",
        "proxy-user",
        "proxy-users",
        "ai-access",
        "ai-access-log",
        "ai-identity",
        "ai-connection",
        "ai-connections",
        "ai-requests",
        "ai-identities",
        "managed-host",
        "managed-hosts",
        "enrollment",
        "enrollments",
    }
) | v30cli.RESOURCES

AGENT_ONLY_MUTATE = frozenset({"remote-service", "remote-services"})

OBSOLETE = {
    "object": "Use network-object / service-object instead.",
    "objects": "Use show network-objects / show service-objects instead.",
    "object-group": "Use network-group instead.",
    "object-groups": "Use show network-groups instead.",
    "fixed-tcp": "Fixed TCP is a Service Object type. Use: set service-object <NAME> type fixed-tcp port <PORT>",
    "published-service": "Use remote-service on the Agent Host.",
    "published-services": "Use show remote-services on the Agent Host, or show managed-host <HOST> remote-services on the Server.",
    "ai-principal": "Use ai-identity instead.",
    "ai-principals": "Use show ai-identities instead.",
    "client": "Use managed-host instead.",
    "clients": "Use show managed-hosts instead.",
    "managed-endpoint": "Use managed-host instead.",
    "managed-endpoints": "Use show managed-hosts instead.",
}


def _role(plane: ControlPlane) -> str:
    return v24.detect_cli_role(plane.root)


def _policy_resource_label(res: str) -> str:
    mapping = {
        "remote-access": "Remote Access policy",
        "internet-access": "Internet Access policy",
        "ai-access": "AI Access policy",
    }
    return mapping.get(res, res.replace("-", " ").title())


def _require_server(plane: ControlPlane, resource: str) -> None:
    if _role(plane) == "agent":
        raise ControlPlaneError(v24.role_error_server_resource(resource))


def _require_agent(plane: ControlPlane) -> None:
    if _role(plane) == "server":
        raise ControlPlaneError(v24.role_error_agent_resource())


def maybe_handle_obsolete(res: str) -> None:
    if res in OBSOLETE:
        raise ControlPlaneError(
            "ERROR:\n'%s' is not part of the canonical DRLink CLI.\n\n%s\n\nNo changes were applied."
            % (res, OBSOLETE[res])
        )


def _legacy_backend_resource(res: str) -> bool:
    """True when a non-canonical noun still has a working backend implementation.

    Discovery omits these names. Explicit invocation falls through to the
    control-plane backend rather than hard-failing operators and MCP tests.
    """
    return res in OBSOLETE


def _guided_create_available() -> bool:
    from drlink_v24_wizard import wizard_available

    return wizard_available()


def _v24_named_kv(tokens: list[str]) -> bool:
    """True when tokens look like the v2.4 named-key oneshot form."""
    if not tokens:
        return False
    return str(tokens[0]).strip().lower() in (
        "mode",
        "source",
        "destination",
        "service",
        "permission",
        "type",
        "value",
        "members",
        "port",
    )


def handle_show(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    if res in v30cli.SHOW:
        _require_server(plane, res.replace("-", " ").title())
        return v30cli.show(plane, rest)
    if _legacy_backend_resource(res):
        return None
    if res == "status":
        sys.stdout.write(plane.format_status())
        return 0
    if res == "agent":
        # Agent Host local view (canonical). Server uses show managed-host <HOST> agent.
        if _role(plane) == "server":
            raise ControlPlaneError(
                v24.cli_error(
                    "Use show managed-host <HOST> agent on the DRLink Server.",
                    expected="  show managed-host <HOST> agent",
                )
            )
        sys.stdout.write(v24.format_show_agent(plane.root))
        return 0
    if res in ("network-objects",):
        _require_server(plane, "Network Objects")
        rows = list(v24.list_network_objects(plane))
        if not rows:
            sys.stdout.write("No Network Objects configured.\n")
            return 0
        sys.stdout.write("%-16s %s\n" % ("NAME", "TYPE"))
        for row in rows:
            sys.stdout.write("%-16s %s\n" % (row["name"], row["type"]))
        return 0
    if res == "network-object":
        _require_server(plane, "Network Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show network-object <OBJECT>")
        name = rest[1]
        obj = plane.get_object(name)
        if not obj:
            raise ControlPlaneError(v24.cli_error("Network Object '%s' was not found." % name))
        if len(rest) >= 3 and rest[2] == "references":
            refs = plane.object_references(name)
            sys.stdout.write(v24.format_references_view(refs))
            return 0
        if len(rest) >= 3:
            raise ControlPlaneError(
                v24.cli_error(
                    "Unknown Network Object view '%s'." % rest[2],
                    expected="  references",
                )
            )
        if obj["type"] == "managed_endpoint" or obj["origin"] == "managed":
            client = None
            try:
                client = plane.get_client(name)
            except ControlPlaneError:
                client = None
            hostname = client["hostname"] if client else "-"
            status = (
                _presence_word(plane.managed_host_connectivity(client))
                if client
                else "Managed Host"
            )
            sys.stdout.write(
                "Network Object: %s\nType : Managed Host\nOrigin: Managed Host\nHostname: %s\nStatus: %s\n"
                % (obj["name"], hostname or "-", status)
            )
            return 0
        payload = dict(obj)
        values = payload.get("values") or plane._object_values(payload["id"])
        sys.stdout.write(
            "Network Object: %s\nType : %s\nValue: %s\n"
            % (payload["name"], v24.display_network_type(payload["type"]), values[0] if values else "-")
        )
        return 0
    if res in ("network-groups",):
        _require_server(plane, "Network Groups")
        rows = plane.conn.execute("SELECT name FROM object_groups ORDER BY name").fetchall()
        if not rows:
            sys.stdout.write("No Network Groups configured.\n")
            return 0
        for g in rows:
            sys.stdout.write("%s\n" % g["name"])
        return 0
    if res == "network-group":
        _require_server(plane, "Network Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show network-group <GROUP>")
        g = plane.get_object_group(rest[1])
        if not g:
            raise ControlPlaneError(v24.cli_error("Network Group '%s' was not found." % rest[1]))
        if len(rest) >= 3 and rest[2] == "references":
            refs = v24.network_group_references(plane, rest[1])
            sys.stdout.write(v24.format_references_view(refs))
            return 0
        if len(rest) >= 3:
            raise ControlPlaneError(
                v24.cli_error(
                    "Unknown Network Group view '%s'." % rest[2],
                    expected="  references",
                )
            )
        sys.stdout.write("Network Group: %s\n" % g["name"])
        for mem in plane._expand_group_members(g["id"], set()):
            sys.stdout.write("  %s\n" % mem["name"])
        return 0
    if res in ("service-objects",):
        _require_server(plane, "Service Objects")
        sys.stdout.write("%-16s %-10s %s\n" % ("NAME", "TYPE", "PORT"))
        for row in plane.conn.execute("SELECT name, type, port FROM service_objects ORDER BY name"):
            sys.stdout.write("%-16s %-10s %s\n" % (row["name"], row["type"], row["port"]))
        return 0
    if res == "service-object":
        _require_server(plane, "Service Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show service-object <SERVICE>")
        sobj = v24.get_service_object(plane, rest[1])
        if not sobj:
            raise ControlPlaneError(v24.cli_error("Service Object '%s' was not found." % rest[1]))
        if len(rest) >= 3 and rest[2] == "references":
            refs = v24.service_object_references(plane, rest[1])
            sys.stdout.write(v24.format_references_view(refs))
            return 0
        if len(rest) >= 3:
            raise ControlPlaneError(
                v24.cli_error(
                    "Unknown Service Object view '%s'." % rest[2],
                    expected="  references",
                )
            )
        sys.stdout.write(
            "Service Object: %s\nType : %s\nPort : %s\n" % (sobj["name"], sobj["type"], sobj["port"])
        )
        return 0
    if res in ("service-groups",):
        _require_server(plane, "Service Groups")
        rows = plane.conn.execute("SELECT name FROM service_groups ORDER BY name").fetchall()
        if not rows:
            sys.stdout.write("No Service Groups configured.\n")
            return 0
        for g in rows:
            sys.stdout.write("%s\n" % g["name"])
        return 0
    if res == "service-group":
        _require_server(plane, "Service Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show service-group <GROUP>")
        g = v24.get_service_group(plane, rest[1])
        if not g:
            raise ControlPlaneError(v24.cli_error("Service Group '%s' was not found." % rest[1]))
        if len(rest) >= 3 and rest[2] == "references":
            refs = v24.service_group_references(plane, rest[1])
            sys.stdout.write(v24.format_references_view(refs))
            return 0
        if len(rest) >= 3:
            raise ControlPlaneError(
                v24.cli_error(
                    "Unknown Service Group view '%s'." % rest[2],
                    expected="  references",
                )
            )
        sys.stdout.write("Service Group: %s\n" % g["name"])
        for m in plane.conn.execute(
            "SELECT s.name FROM service_group_members x JOIN service_objects s ON s.id = x.service_object_id WHERE x.group_id = ?",
            (g["id"],),
        ):
            sys.stdout.write("  %s\n" % m["name"])
        return 0
    if res in ("permission-objects",):
        _require_server(plane, "Permission Objects")
        rows = plane.conn.execute("SELECT name FROM permission_objects ORDER BY name").fetchall()
        if not rows:
            sys.stdout.write("No Permission Objects configured.\n")
            return 0
        for row in rows:
            sys.stdout.write("%s\n" % row["name"])
        return 0
    if res == "permission-object":
        _require_server(plane, "Permission Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show permission-object <PERMISSION>")
        pobj = v24.get_permission_object(plane, rest[1])
        if not pobj:
            raise ControlPlaneError(v24.cli_error("Permission Object '%s' was not found." % rest[1]))
        sys.stdout.write("Permission Object: %s\n\nPermissions:\n" % pobj["name"])
        for r in plane.conn.execute(
            "SELECT permission FROM permission_object_members WHERE permission_object_id = ? ORDER BY permission",
            (pobj["id"],),
        ):
            sys.stdout.write("  %s\n" % r["permission"])
        return 0
    if res in ("permission-groups",):
        _require_server(plane, "Permission Groups")
        rows = plane.conn.execute("SELECT name FROM permission_groups ORDER BY name").fetchall()
        if not rows:
            sys.stdout.write("No Permission Groups configured.\n")
            return 0
        for row in rows:
            sys.stdout.write("%s\n" % row["name"])
        return 0
    if res == "permission-group":
        _require_server(plane, "Permission Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show permission-group <GROUP>")
        g = v24.get_permission_group(plane, rest[1])
        if not g:
            raise ControlPlaneError(v24.cli_error("Permission Group '%s' was not found." % rest[1]))
        sys.stdout.write("Permission Group: %s\n" % g["name"])
        for m in plane.conn.execute(
            "SELECT p.name FROM permission_group_members x JOIN permission_objects p ON p.id = x.permission_object_id WHERE x.group_id = ?",
            (g["id"],),
        ):
            sys.stdout.write("  %s\n" % m["name"])
        return 0
    if res in ("managed-hosts",):
        _require_server(plane, "Managed Hosts")
        rows = plane.conn.execute(
            "SELECT id, label, hostname, status, connected, trust_status, last_seen, "
            "agent_heartbeat_at, agent_lifecycle_state "
            "FROM clients ORDER BY COALESCE(label, hostname, id)"
        ).fetchall()
        if not rows:
            sys.stdout.write("No Managed Hosts enrolled.\n")
            return 0
        for row in rows:
            sys.stdout.write(
                "%s %s %s\n"
                % (
                    row["label"] or row["hostname"] or row["id"][:8],
                    row["hostname"] or "-",
                    plane.managed_host_connectivity(row),
                )
            )
        return 0
    if res == "managed-host":
        _require_server(plane, "Managed Hosts")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show managed-host <HOST>")
        client = plane.require_client(rest[1])
        view = rest[2] if len(rest) > 2 else "overview"
        if view == "admission":
            if len(rest) != 3:
                raise ControlPlaneError("Usage: show managed-host <HOST> admission")
            state = str(client["admission_state"] or "UNKNOWN")
            trusted = str(client["trust_status"] or "UNKNOWN")
            connectivity = plane.managed_host_connectivity(client)
            eligible = state == "APPROVED" and trusted == "trusted"
            sys.stdout.write(
                "Managed Host Admission: %s\n"
                "Admission state: %s\n"
                "Management trust: %s\n"
                "Connectivity: %s\n"
                "Changed by: %s\n"
                "Changed at: %s\n"
                "New Host-bound access: %s\n"
                "Admission does not revoke identity or release service ports.\n"
                % (
                    client["label"] or client["hostname"] or client["id"][:8],
                    state, trusted, connectivity,
                    client["admission_actor"] or "-",
                    client["admission_changed_at"] or "-",
                    "Normal policy applies" if eligible else "DENY until approved and trusted",
                )
            )
            return 0
        if view == "remote-services":
            sys.stdout.write("%-18s %-14s %-10s %-24s %s\n" % ("NAME", "DESTINATION", "SERVICE", "ENDPOINT", "STATUS"))
            for s in plane.conn.execute(
                "SELECT s.name, s.public_port, s.enabled, m.destination_name, m.status, "
                "m.service_object_id, m.pending_allocation, m.runtime_verified "
                "FROM published_services s LEFT JOIN remote_service_meta m ON m.service_id = s.id "
                "WHERE s.client_id = ? AND s.released = 0 ORDER BY s.name",
                (client["id"],),
            ):
                sobj = None
                if s["service_object_id"]:
                    sobj = plane.conn.execute(
                        "SELECT name FROM service_objects WHERE id = ?", (s["service_object_id"],)
                    ).fetchone()
                endpoint = (
                    "Pending allocation"
                    if s["pending_allocation"]
                    else (
                        "%s:%s" % (_public_endpoint_host(plane), s["public_port"])
                        if s["public_port"]
                        else "-"
                    )
                )
                try:
                    verified = bool(s["runtime_verified"])
                except (KeyError, IndexError, TypeError):
                    verified = False
                status = v24.inventory_remote_service_status(
                    plane,
                    client,
                    enabled=bool(s["enabled"]),
                    stored_status=s["status"] or "",
                    runtime_verified=verified,
                )
                sys.stdout.write(
                    "%-18s %-14s %-10s %-24s %s\n"
                    % (
                        s["name"],
                        s["destination_name"] or "-",
                        sobj["name"] if sobj else "-",
                        endpoint,
                        status,
                    )
                )
            return 0
        if view == "agent":
            host_label = client["label"] or client["hostname"] or client["id"][:8]
            connectivity = plane.managed_host_connectivity(client)
            connection = _presence_word(connectivity)
            last_seen = client["last_seen"] or "Never"
            lines = [
                "Managed Host Agent: %s" % host_label,
                "Connection   : %s" % connection,
                "Host status  : %s" % connectivity,
                "AI executor  : %s" % plane.ai_executor_status(client),
                "Last seen    : %s" % last_seen,
                "Agent version: Not reported to Server",
                "Source HEAD  : Not reported to Server",
                "FRP version  : Not reported to Server",
                "",
                "Runtime health details are reported by the Agent Host via:",
                "  show status",
            ]
            sys.stdout.write("\n".join(lines) + "\n")
            return 0
        if view == "addresses":
            host_label = client["label"] or client["hostname"] or client["id"][:8]
            ep = plane.conn.execute(
                "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id = o.id "
                "WHERE e.client_id = ?",
                (client["id"],),
            ).fetchone()
            sys.stdout.write("Managed Host Addresses: %s\n" % host_label)
            if not ep:
                sys.stdout.write("  None\n")
                return 0
            addrs = plane.endpoint_addresses(ep["name"])
            usable = [
                a
                for a in addrs
                if a.get("active") and str(a.get("scope") or "") not in ("loopback", "link-local", "special")
            ]
            if not usable:
                sys.stdout.write("  None\n")
                return 0
            for a in usable:
                sys.stdout.write(
                    "  %-18s %-8s %s\n"
                    % (a.get("address") or "-", a.get("scope") or "-", a.get("interface_name") or "-")
                )
            return 0
        if view != "overview":
            raise ControlPlaneError(
                v24.cli_error(
                    "Unknown Managed Host view '%s'." % view,
                    expected="  remote-services\n  agent\n  addresses\n  admission",
                )
            )
        connectivity = plane.managed_host_connectivity(client)
        sys.stdout.write(
            "Managed Host: %s\nHostname: %s\nStatus: %s\nAgent: %s\nAI executor: %s\n"
            % (
                client["label"] or client["hostname"] or client["id"][:8],
                client["hostname"] or "-",
                connectivity,
                _presence_word(connectivity),
                plane.ai_executor_status(client),
            )
        )
        return 0
    if res == "enrollment":
        _require_server(plane, "Enrollments")
        if len(rest) != 2:
            raise ControlPlaneError("Usage: show enrollment <ENROLLMENT>")
        row = plane.conn.execute(
            "SELECT id, kind, status, created_at, expires_at FROM enrollments WHERE id = ?",
            (rest[1],),
        ).fetchone()
        if not row:
            raise ControlPlaneError(v24.cli_error("Enrollment '%s' was not found." % rest[1]))
        sys.stdout.write(
            "Enrollment : %s\n"
            "Kind       : %s\n"
            "Status     : %s\n"
            "Created    : %s\n"
            "Expires    : %s\n"
            % (
                row["id"],
                row["kind"],
                row["status"],
                row["created_at"],
                row["expires_at"] or "-",
            )
        )
        return 0
    if res in ("ai-identities",):
        _require_server(plane, "AI Identities")
        rows = plane.conn.execute(
            "SELECT name, enabled, credential_status FROM ai_principals "
            "WHERE name <> '__oauth_unbound__' ORDER BY name"
        ).fetchall()
        if not rows:
            sys.stdout.write("No AI Identities configured.\n")
            return 0
        for p in rows:
            status = "VERIFIED" if str(p["credential_status"] or "").lower() in ("verified", "active", "configured", "ok") else (
                p["credential_status"] or "UNBOUND"
            )
            sys.stdout.write("%s %s\n" % (p["name"], status))
        return 0
    if res == "ai-identity":
        _require_server(plane, "AI Identities")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show ai-identity <IDENTITY>")
        p = plane.get_principal(rest[1])
        if not p:
            raise ControlPlaneError(v24.cli_error("AI Identity '%s' was not found." % rest[1]))
        status = "VERIFIED" if str(p["credential_status"] or "").lower() in ("verified", "active", "configured", "ok") else (
            p["credential_status"] or "UNBOUND"
        )
        sys.stdout.write("AI Identity : %s\nStatus      : %s\n" % (p["name"], status))
        _show_ai_identity_detail(plane, p)
        return 0
    if res in ("ai-connections", "ai-requests"):
        _require_server(plane, "AI Identities")
        if len(rest) != 1:
            raise ControlPlaneError(AI_ACCOUNT_USAGE)
        return _show_ai_connections(plane) if res == "ai-connections" else _show_ai_requests(plane)
    if res == "remote-access":
        _require_server(plane, "Remote Access policy")
        return _show_policy(plane, "remote", rest)
    if res == "internet-access":
        _require_server(plane, "Internet Access policy")
        return _show_policy(plane, "internet", rest)
    if res in ("proxy-user", "proxy-users"):
        _require_server(plane, "Proxy Users")
        return _show_proxy_users(plane, rest)
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        if len(rest) == 1:
            cap_n = plane.conn.execute("SELECT COUNT(*) FROM ai_access_rules").fetchone()[0]
            v24_n = plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0]
            if int(cap_n or 0) and not int(v24_n or 0):
                return None
        if len(rest) >= 3 and rest[2] in ("impact",):
            return None
        if len(rest) >= 2:
            v24_row = plane.conn.execute(
                "SELECT id FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
            ).fetchone()
            cap_row = plane.conn.execute(
                "SELECT id FROM ai_access_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
            ).fetchone()
            if cap_row is not None and v24_row is None:
                return None
        return _show_ai_policy(plane, rest)
    if res == "ai-access-log":
        _require_server(plane, "AI Access Log")
        return _show_ai_log(plane, rest[1:])
    if res in ("remote-services",):
        _require_agent(plane)
        sys.stdout.write("%-18s %-14s %-10s %-24s %s\n" % ("NAME", "DESTINATION", "SERVICE", "ENDPOINT", "STATUS"))
        for row in plane.conn.execute("SELECT * FROM agent_remote_services WHERE delete_pending = 0 ORDER BY name"):
            endpoint = (
                "Pending allocation"
                if row["pending_allocation"] or row["endpoint_port"] is None
                else "%s:%s" % (_public_endpoint_host(plane, row["endpoint_host"]), row["endpoint_port"])
            )
            sys.stdout.write(
                "%-18s %-14s %-10s %-24s %s\n"
                % (row["name"], row["destination"], row["service_object"], endpoint, row["status"])
            )
        return 0
    if res == "remote-service":
        _require_agent(plane)
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show remote-service <NAME>")
        row = plane.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (rest[1],)
        ).fetchone()
        if not row or row["delete_pending"]:
            raise ControlPlaneError(v24.cli_error("Remote Service '%s' was not found." % rest[1]))
        endpoint = (
            "Pending allocation"
            if row["pending_allocation"] or row["endpoint_port"] is None
            else "%s:%s" % (_public_endpoint_host(plane, row["endpoint_host"]), row["endpoint_port"])
        )
        sys.stdout.write(
            "Remote Service: %s\nDestination: %s\nService: %s\nStatus: %s\nEndpoint: %s\nEnabled: %s\n"
            % (
                row["name"],
                row["destination"],
                row["service_object"],
                row["status"],
                endpoint,
                "YES" if row["enabled"] else "NO",
            )
        )
        if row["reason"]:
            sys.stdout.write("Reason: %s\n" % row["reason"])
        return 0
    return None


AI_ACCOUNT_USAGE = (
    "Usage:\n"
    "  show ai-identities\n"
    "  show ai-identity <NAME>\n"
    "  set ai-identity <NAME> mcp-account             create an account for one MCP user\n"
    "  set ai-identity <NAME> enabled|disabled\n"
    "  set ai-identity <NAME> expires <ISO-8601>|never\n"
    "  set ai-identity <NAME> command-timeout <SECONDS>|default\n"
    "  show ai-requests                               sign-ins waiting for approval\n"
    "  system credential approve-oauth <REQUEST> <NAME>\n"
    "  system credential deny-oauth <REQUEST>\n"
    "  show ai-connections\n"
    "  unset ai-connection <CONNECTION>"
)


def _show_ai_identity_detail(plane: ControlPlane, principal) -> None:
    import drlink_mcp_accounts as accounts

    view = next(row for row in accounts.list_accounts(plane) if row["id"] == principal["id"])
    rules = [
        "%s%s" % (rule["name"], "" if rule["enabled"] else " (disabled)") for rule in view["rules"]
    ]
    none = (
        "no rule; every request is denied"
        if view["kind"] == accounts.KIND_ACCOUNT
        else "no rule names this identity"
    )
    sys.stdout.write(
        "Type        : %s\nState       : %s\nSign-in     : %s\nExpires     : %s\n"
        "Commands    : %s\nAI Access   : %s\n"
        % (
            "MCP account" if view["kind"] == accounts.KIND_ACCOUNT else "AI Identity",
            view["state"].upper(),
            "last %s" % view["last_authenticated_at"]
            if view["last_authenticated_at"]
            else "never",
            view["expires_at"] or "never",
            "stop after %s seconds" % view["command_timeout_seconds"]
            if view["command_timeout_seconds"]
            else "default time limit",
            ", ".join(rules) or none,
        )
    )
    connections = accounts.list_connections(plane, name=principal["name"])
    sys.stdout.write("Connections : %d\n" % len(connections))
    for row in connections:
        sys.stdout.write(
            "  %s  %s  %s\n" % (row["id"], row["state"].upper(), row["client_name"] or "-")
        )


def _show_ai_connections(plane: ControlPlane) -> int:
    import drlink_mcp_accounts as accounts

    rows = accounts.list_connections(plane)
    if not rows:
        sys.stdout.write("No MCP client is connected.\n")
        return 0
    sys.stdout.write(
        "%-22s %-20s %-18s %-22s %s\n" % ("CONNECTION", "IDENTITY", "STATE", "LAST USED", "CLIENT")
    )
    for row in rows:
        sys.stdout.write(
            "%-22s %-20s %-18s %-22s %s\n"
            % (
                row["id"],
                row["identity"],
                row["state"].upper(),
                row["last_used_at"] or "never",
                row["client_name"] or "-",
            )
        )
    return 0


def _show_ai_requests(plane: ControlPlane) -> int:
    import drlink_mcp_accounts as accounts

    rows = accounts.list_requests(plane)
    if not rows:
        sys.stdout.write("No sign-in is waiting for approval.\n")
        return 0
    for row in rows:
        sys.stdout.write(
            "Request   : %s\nClient    : %s (name given by the client, not verified)\n"
            "Returns to: %s\nFrom      : %s\nExpires   : %s\n"
            % (
                row["id"],
                row["client_name"] or "-",
                row["redirect_host"] or "-",
                row["source_ip"] or "-",
                row["expires_at"],
            )
        )
        if row["identity"]:
            sys.stdout.write(
                "Identity  : %s\nApprove   : system credential approve-oauth %s\n\n"
                % (row["identity"], row["id"])
            )
        else:
            sys.stdout.write(
                "Approve   : system credential approve-oauth %s <AI-IDENTITY>\n\n" % row["id"]
            )
    sys.stdout.write(
        "Check with the person that they started the request before approving it.\n"
    )
    return 0


def _set_ai_account(plane: ControlPlane, rest: list[str]) -> int:
    import drlink_mcp_accounts as accounts
    from drlink_control_cli import _run

    name, action = rest[1], str(rest[2]).lower()
    if action == "mcp-account" and len(rest) == 3:
        accounts.create_account(plane, name)
        sys.stdout.write(
            "MCP account created: %s\n\nIt has no access yet. Give it a WHITELIST rule:\n"
            "  set ai-access <RULE> source %s destination <HOST> permission <PERMISSION> "
            "mode whitelist enabled\n\n"
            "When the person connects their MCP client:\n"
            "  show ai-requests\n"
            "  system credential approve-oauth <REQUEST> %s\n" % (name, name, name)
        )
        return 0
    if action in ("enabled", "disabled") and len(rest) == 3:
        change, done = {"enabled": action == "enabled"}, action
    elif action == "expires" and len(rest) == 4:
        change, done = {"expires_at": rest[3]}, "expiry set"
    elif action == "command-timeout" and len(rest) == 4:
        change, done = {"command_timeout": rest[3]}, "command time limit set"
    else:
        raise ControlPlaneError(AI_ACCOUNT_USAGE)
    result = _run(accounts.update_account, plane, name, **change)
    if isinstance(result, dict) and result.get("cancelled"):
        return 1
    sys.stdout.write("AI Identity %s: %s\n" % (done, name))
    return 0


PROXY_USER_USAGE = (
    "Usage:\n"
    "  show proxy-users\n"
    "  show proxy-user <USER>\n"
    "  set proxy-user <USER>                      create a user (asks for a password)\n"
    "  set proxy-user <USER> password             change the password (asks for it)\n"
    "  set proxy-user <USER> password-stdin       create, or change the password, from stdin\n"
    "  set proxy-user <USER> description <TEXT>\n"
    "  set proxy-user <USER> enabled|disabled|revoked\n"
    "  unset proxy-user <USER>\n"
    "  set internet-access <RULE> proxy-users <USER[,USER]>|none"
)


def _read_proxy_password(*, from_stdin: bool) -> str:
    """Read a password without echo, arguments, or shell history."""
    from drlink_control_cli import _stdin_is_interactive

    if from_stdin:
        value = sys.stdin.readline()
        return value[:-1] if value.endswith("\n") else value
    if not _stdin_is_interactive():
        raise ControlPlaneError(
            "ERROR:\nA password prompt needs a terminal.\n\nNo changes were applied.\n\n"
            "For automation: set proxy-user <USER> password-stdin < FILE"
        )
    import getpass

    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Repeat password: "):
        raise ControlPlaneError(
            "ERROR:\nThe two passwords are different.\n\nNo changes were applied."
        )
    return first


def _proxy_endpoint(plane: ControlPlane) -> tuple[str, str]:
    """Return (address clients use, state) of the TLS proxy port."""
    from drlink_proxy_tls import proxy_endpoint

    info = proxy_endpoint(plane.root)
    text = {
        "listening": "LISTENING",
        "off": "OFF (no enabled rule requires a Proxy User)",
        "error": "ERROR (%s)" % (info["error"] or "see the drlink-egress log"),
    }.get(info["state"], "UNKNOWN (drlink-egress is not reporting)")
    return info["address"] or "-", text


def _show_proxy_users(plane: ControlPlane, rest: list[str]) -> int:
    from drlink_proxy_users import get_proxy_user, list_proxy_users

    if rest[0] == "proxy-user":
        if len(rest) != 2:
            raise ControlPlaneError(PROXY_USER_USAGE)
        user = get_proxy_user(plane, rest[1])
        rules = [
            "%s%s" % (rule["name"], "" if rule["enabled"] else " (disabled)")
            for rule in user["rules"]
        ]
        sys.stdout.write(
            "Proxy User       : %s\nStatus           : %s\nDescription      : %s\n"
            "Password changed : %s\nCreated          : %s\nInternet Access  : %s\n"
            % (
                user["name"],
                user["status"].upper(),
                user["description"] or "-",
                user["password_changed_at"] or "-",
                user["created_at"],
                ", ".join(rules) or "no rule names this user",
            )
        )
        return 0
    if len(rest) != 1:
        raise ControlPlaneError(PROXY_USER_USAGE)
    address, state = _proxy_endpoint(plane)
    sys.stdout.write("TLS proxy : %s\nState     : %s\n\n" % (address, state))
    users = list_proxy_users(plane)
    if not users:
        sys.stdout.write("No Proxy Users.\n")
        return 0
    sys.stdout.write("%-24s %-10s %-22s %s\n" % ("NAME", "STATUS", "PASSWORD CHANGED", "RULES"))
    for user in users:
        sys.stdout.write(
            "%-24s %-10s %-22s %s\n"
            % (
                user["name"],
                user["status"].upper(),
                user["password_changed_at"] or "-",
                ", ".join(rule["name"] for rule in user["rules"]) or "-",
            )
        )
    return 0


def _set_proxy_user(plane: ControlPlane, rest: list[str]) -> int:
    import drlink_proxy_users as users
    from drlink_control_cli import _run

    if len(rest) < 2:
        raise ControlPlaneError(PROXY_USER_USAGE)
    name = rest[1]
    action = str(rest[2]).lower() if len(rest) > 2 else ""
    if action in ("password", "password-stdin") and len(rest) > 3:
        raise ControlPlaneError(
            "ERROR:\nA password is never taken from the command line, where history and "
            "process lists can show it.\n\nNo changes were applied.\n\n"
            "Use: set proxy-user %s password" % name
        )
    exists = any(
        user["name"].lower() == name.lower() for user in users.list_proxy_users(plane)
    )
    if action in ("", "password", "password-stdin"):
        if not action and exists:
            raise ControlPlaneError(
                "ERROR:\nProxy User '%s' already exists.\n\nNo changes were applied.\n\n%s"
                % (name, PROXY_USER_USAGE)
            )
        if action == "password" and not exists:
            users.get_proxy_user(plane, name)  # raises "was not found"
        if not exists:
            users.validate_user_name(name)
        password = _read_proxy_password(from_stdin=action == "password-stdin")
        if exists:
            users.set_proxy_user_password(plane, name, password)
            sys.stdout.write("Proxy User password changed: %s\n" % name)
        else:
            users.create_proxy_user(plane, name, password)
            sys.stdout.write(
                "Proxy User created: %s\n\nIt can sign in once a rule names it:\n"
                "  set internet-access <RULE> proxy-users %s\n" % (name, name)
            )
        return 0
    if action == "description" and len(rest) >= 4:
        users.set_proxy_user_description(plane, name, " ".join(rest[3:]))
        sys.stdout.write("Proxy User description set: %s\n" % name)
        return 0
    status = {
        "enabled": users.STATUS_ACTIVE,
        "disabled": users.STATUS_DISABLED,
        "revoked": users.STATUS_REVOKED,
    }.get(action)
    if status is None or len(rest) != 3:
        raise ControlPlaneError(PROXY_USER_USAGE)
    result = _run(users.set_proxy_user_status, plane, name, status)
    if isinstance(result, dict) and result.get("cancelled"):
        return 1
    if isinstance(result, dict) and result.get("changed") is False:
        sys.stdout.write("Proxy User is already %s: %s\n" % (action, name))
        return 0
    sys.stdout.write("Proxy User %s: %s\n" % (action, name))
    return 0


def _show_policy(plane: ControlPlane, family: str, rest: list[str]) -> int:
    pol = v24.get_access_policy(plane, family)
    title = "Remote Access" if family == "remote" else "Internet Access"
    if len(rest) == 1:
        sys.stdout.write("%s\n%s\n\n" % (title, "=" * len(title)))
        if pol["mode"] is None:
            sys.stdout.write("Mode        : No Policy\nEnforcement : -\nUnmatched   : ALLOW\n")
        else:
            # unmatched / default action when no rule matches
            eff = v24.effective_policy_result(pol["mode"], pol["enforcement"], False)
            if str(pol["enforcement"]).lower() == "disabled":
                eff = "ALLOW ALL"
            elif pol["mode"] == "whitelist":
                # With zero rules, whitelist is DENY ALL
                count = plane.conn.execute(
                    "SELECT COUNT(*) FROM policy_rules WHERE plane = ?", (family,)
                ).fetchone()[0]
                if int(count or 0) == 0:
                    eff = "DENY ALL"
                else:
                    enabled = plane.conn.execute(
                        "SELECT COUNT(*) FROM policy_rules WHERE plane = ? AND enabled = 1", (family,)
                    ).fetchone()[0]
                    if int(enabled or 0) == 0:
                        eff = "DENY ALL"
            elif pol["mode"] == "blacklist":
                count = plane.conn.execute(
                    "SELECT COUNT(*) FROM policy_rules WHERE plane = ?", (family,)
                ).fetchone()[0]
                if int(count or 0) == 0:
                    eff = "ALLOW ALL"
            sys.stdout.write(
                "Mode        : %s\nEnforcement : %s\nUnmatched   : %s\n"
                % (pol["mode"].upper(), str(pol["enforcement"]).upper(), eff)
            )
        sys.stdout.write("\nRules:\n")
        for row in plane.conn.execute(
            "SELECT name, enabled FROM policy_rules WHERE plane = ? ORDER BY name", (family,)
        ):
            sys.stdout.write("  %s (%s)\n" % (row["name"], "enabled" if row["enabled"] else "disabled"))
        return 0
    rule = plane._get_rule(family, rest[1])
    if not rule:
        raise ControlPlaneError(v24.cli_error("Rule '%s' was not found." % rest[1]))
    view = plane._rule_view(rule)
    sys.stdout.write(
        "%s Rule: %s\nSource: %s\nDestination: %s\nService: %s\nEnabled: %s\n"
        % (
            title,
            view["name"],
            ", ".join(view.get("sources") or []) or "-",
            ", ".join(view.get("destinations") or []) or "-",
            ", ".join(view.get("services") or []) or "-",
            "YES" if view["enabled"] else "NO",
        )
    )
    if view.get("expires_at"):
        sys.stdout.write("Expires: %s\n" % view["expires_at"])
    if family == "internet":
        sys.stdout.write(
            "Proxy Users: %s\n"
            % (
                (", ".join(view["proxy_users"]) or "required, but none are named (DENY)")
                if view.get("proxy_auth_required")
                else "not required (source-only)"
            )
        )
    return 0


def _show_ai_policy(plane: ControlPlane, rest: list[str]) -> int:
    pol = v24.get_access_policy(plane, "ai")
    if len(rest) == 1:
        sys.stdout.write("AI Access\n=========\n\n")
        if pol["mode"] is None:
            sys.stdout.write("Mode        : No Policy\nEnforcement : -\nUnmatched   : ALLOW\n")
        else:
            eff = "ALLOW ALL" if str(pol["enforcement"]).lower() == "disabled" else (
                "DENY ALL" if pol["mode"] == "whitelist" else "ALLOW ALL"
            )
            count = plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0]
            if pol["mode"] == "whitelist" and int(count or 0) == 0 and str(pol["enforcement"]).lower() != "disabled":
                eff = "DENY ALL"
            sys.stdout.write(
                "Mode        : %s\nEnforcement : %s\nUnmatched   : %s\n"
                % (pol["mode"].upper(), str(pol["enforcement"]).upper(), eff)
            )
        sys.stdout.write("\nRules:\n")
        for row in plane.conn.execute("SELECT name, enabled FROM ai_policy_rules ORDER BY name"):
            sys.stdout.write("  %s (%s)\n" % (row["name"], "enabled" if row["enabled"] else "disabled"))
        return 0
    row = plane.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
    ).fetchone()
    if not row:
        raise ControlPlaneError(v24.cli_error("Rule '%s' was not found." % rest[1]))
    principal = plane.conn.execute(
        "SELECT name FROM ai_principals WHERE id = ?", (row["source_identity_id"],)
    ).fetchone()
    dest_label = "-"
    if row["destination_ref_kind"] == "object" and row["destination_ref_id"]:
        dest = plane.conn.execute(
            "SELECT name FROM objects WHERE id = ?", (row["destination_ref_id"],)
        ).fetchone()
        dest_label = dest["name"] if dest else "-"
    elif row["destination_ref_kind"] == "group" and row["destination_ref_id"]:
        dest = plane.conn.execute(
            "SELECT name FROM object_groups WHERE id = ?", (row["destination_ref_id"],)
        ).fetchone()
        dest_label = dest["name"] if dest else "-"
    perm_label = "-"
    if row["permission_ref_kind"] == "permission_object" and row["permission_ref_id"]:
        perm = plane.conn.execute(
            "SELECT name FROM permission_objects WHERE id = ?", (row["permission_ref_id"],)
        ).fetchone()
        perm_label = perm["name"] if perm else "-"
    elif row["permission_ref_kind"] == "permission_group" and row["permission_ref_id"]:
        perm = plane.conn.execute(
            "SELECT name FROM permission_groups WHERE id = ?", (row["permission_ref_id"],)
        ).fetchone()
        perm_label = perm["name"] if perm else "-"
    lines = [
        "AI Access Rule: %s" % row["name"],
        "Source      : %s" % (principal["name"] if principal else "-"),
        "Destination : %s" % dest_label,
        "Permission  : %s" % perm_label,
        "Paths       : %s"
        % (
            ", ".join(v24.list_ai_policy_path_scopes(plane, row["name"]))
            or "-"
        ),
        "Enabled     : %s" % ("YES" if row["enabled"] else "NO"),
    ]
    if pol.get("mode"):
        lines.append("Mode        : %s" % str(pol["mode"]).upper())
        lines.append("Enforcement : %s" % str(pol.get("enforcement") or "-").upper())
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _show_ai_log(plane: ControlPlane, args: list[str]) -> int:
    identity = destination = permission = None
    i = 0
    while i < len(args):
        key = args[i].lower()
        if key in ("identity", "destination", "permission") and i + 1 < len(args):
            if key == "identity":
                identity = args[i + 1]
            elif key == "destination":
                destination = args[i + 1]
            else:
                permission = args[i + 1]
            i += 2
            continue
        i += 1
    sys.stdout.write("%-22s %-10s %-14s %-12s %s\n" % ("TIME", "IDENTITY", "DESTINATION", "PERMISSION", "RESULT"))
    rows = plane.list_ai_activity(principal=identity, endpoint=destination)
    for row in rows:
        perm = permission or "-"
        # Map capability to permission label when possible
        cap = row.get("capability") or row.get("action") or "-"
        if permission and v24.CAP_TO_PERMISSION.get(str(cap)) != permission and str(cap) != permission:
            continue
        sys.stdout.write(
            "%-22s %-10s %-14s %-12s %s\n"
            % (
                row.get("timestamp") or "-",
                row.get("principal") or row.get("principal_name") or "-",
                row.get("endpoint") or "-",
                v24.CAP_TO_PERMISSION.get(str(cap), str(cap)),
                row.get("result") or row.get("decision") or "-",
            )
        )
    return 0


def handle_set(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    if res in v30cli.SET:
        _require_server(plane, res.replace("-", " ").title())
        return v30cli.set_(plane, rest)
    if _legacy_backend_resource(res):
        return None
    if res == "managed-host" and len(rest) >= 3 and rest[2] == "admission":
        _require_server(plane, "Managed Hosts")
        if len(rest) != 4 or rest[3] not in ("approved", "quarantined"):
            raise ControlPlaneError(
                "Usage: set managed-host <HOST> admission approved|quarantined"
            )
        from drlink_control_cli import _stdin_is_interactive
        if not _stdin_is_interactive():
            sys.stdout.write(
                "ERROR: Host admission requires interactive typed confirmation.\n"
                "Run locally as the authorized administrator.\n"
                "No changes were applied.\n"
            )
            return 1
        from drlink_management_host_lifecycle import ManagedHostAdmissionService

        action = "approve" if rest[3] == "approved" else "quarantine"
        required = action.upper()
        with ManagedHostAdmissionService(plane.root) as service:
            preview = service.preview(
                actor_id="cli:local-admin", host=rest[1], operation=action,
            )
            impact = preview["impact"]
            sys.stdout.write(
                "Managed Host admission Change Plan\n"
                "Host       : %s\n"
                "Before     : %s\n"
                "After      : %s\n"
                "Remote Services retained: %s\n"
                "Port reservations retained: %s\n"
                "Warning    : %s\n"
                "No Host identity, management trust, or policy references are removed.\n"
                % (
                    rest[1], impact["before"], impact["after"],
                    impact["services_retained"], impact["port_reservations_retained"],
                    impact["warning"],
                )
            )
            try:
                confirmation = input("Type %s to commit (or anything else to cancel): " % required)
            except (EOFError, KeyboardInterrupt):
                confirmation = ""
            if confirmation.strip() != required:
                sys.stdout.write("Cancelled.\nNo changes were applied.\n")
                return 1
            result = service.apply(
                actor_id="cli:local-admin",
                change_plan_id=preview["change_plan_id"],
                confirmation=confirmation,
            )
        sys.stdout.write(
            "Managed Host admission: %s -> %s (%s).\n"
            % (rest[1], rest[3].upper(), result["status"])
        )
        return 0
    # Policy enable/disable without rule name
    if res in ("remote-access", "internet-access", "ai-access") and len(rest) == 2 and rest[1] in ("enabled", "disabled"):
        _require_server(plane, _policy_resource_label(res))
        from drlink_control_cli import _run

        result = _run(v24.set_policy_enforcement, plane, res, rest[1] == "enabled")
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        title = res.replace("-", " ").title()
        pol = v24.get_access_policy(plane, res)
        sys.stdout.write(
            "%s\n%s\n\nMode        : %s\nEnforcement : %s\nUnmatched   : ALLOW ALL\n\nSaved rules remain unchanged.\n"
            % (
                title,
                "=" * len(title),
                (pol["mode"] or "-").upper(),
                str(pol["enforcement"]).upper(),
            )
            if rest[1] == "disabled" and str(pol["enforcement"]).lower() == "disabled"
            else "%s enforcement enabled.\n" % title
            if rest[1] == "enabled"
            else "Cancelled.\nNo changes were applied.\n"
        )
        return 0
    if res == "network-object":
        _require_server(plane, "Network Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set network-object <NAME> ...")
        name = rest[1]
        if len(rest) == 2:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "network-object", name)
        kv = v24.parse_kv_tokens(
            rest[2:],
            allowed={"type", "value"},
            resource="Network Object",
            allowed_hint="type, value",
        )
        from drlink_control_cli import _run

        result = _run(
            v24.set_network_object,
            plane,
            name,
            type=kv.get("type"),
            value=kv.get("value"),
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Network Object %s: %s\n" % (result["operation"], name))
        return 0
    if res == "network-group":
        _require_server(plane, "Network Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set network-group <NAME> ...")
        name = rest[1]
        kv = (
            v24.parse_kv_tokens(
                rest[2:],
                allowed={"members"},
                resource="Network Group",
                allowed_hint="members",
            )
            if len(rest) > 2
            else {}
        )
        if "members" not in kv:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "network-group", name)
        from drlink_control_cli import _run

        result = _run(
            v24.set_network_group,
            plane,
            name,
            members=v24.parse_csv_list(kv["members"]),
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Network Group set: %s\n" % name)
        return 0
    if res == "service-object":
        _require_server(plane, "Service Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set service-object <NAME> ...")
        name = rest[1]
        if len(rest) == 2:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "service-object", name)
        kv = v24.parse_kv_tokens(
            rest[2:],
            allowed={"type", "port"},
            resource="Service Object",
            allowed_hint="type, port",
        )
        port = int(kv["port"]) if "port" in kv else None
        from drlink_control_cli import _run

        result = _run(
            v24.set_service_object,
            plane,
            name,
            type=kv.get("type"),
            port=port,
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Service Object set: %s\n" % name)
        return 0
    if res == "service-group":
        _require_server(plane, "Service Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set service-group <NAME> ...")
        name = rest[1]
        kv = (
            v24.parse_kv_tokens(
                rest[2:],
                allowed={"members"},
                resource="Service Group",
                allowed_hint="members",
            )
            if len(rest) > 2
            else {}
        )
        if "members" not in kv:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "service-group", name)
        from drlink_control_cli import _run

        result = _run(
            v24.set_service_group,
            plane,
            name,
            members=v24.parse_csv_list(kv.get("members", "")),
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Service Group set: %s\n" % name)
        return 0
    if res == "permission-object":
        _require_server(plane, "Permission Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set permission-object <NAME> ...")
        name = rest[1]
        kv = (
            v24.parse_kv_tokens(
                rest[2:],
                allowed={"permissions"},
                resource="Permission Object",
                allowed_hint="permissions",
            )
            if len(rest) > 2
            else {}
        )
        if "permissions" not in kv:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "permission-object", name)
        from drlink_control_cli import _run

        result = _run(
            v24.set_permission_object,
            plane,
            name,
            permissions=v24.parse_csv_list(kv.get("permissions", "")),
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Permission Object set: %s\n" % name)
        return 0
    if res == "permission-group":
        _require_server(plane, "Permission Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set permission-group <NAME> ...")
        name = rest[1]
        kv = (
            v24.parse_kv_tokens(
                rest[2:],
                allowed={"members"},
                resource="Permission Group",
                allowed_hint="members",
            )
            if len(rest) > 2
            else {}
        )
        if "members" not in kv:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "permission-group", name)
        from drlink_control_cli import _run

        result = _run(
            v24.set_permission_group,
            plane,
            name,
            members=v24.parse_csv_list(kv.get("members", "")),
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Permission Group set: %s\n" % name)
        return 0
    if res == "proxy-user":
        _require_server(plane, "Proxy Users")
        return _set_proxy_user(plane, rest)
    if res in ("remote-access", "internet-access"):
        _require_server(plane, _policy_resource_label(res))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set %s <RULE> ..." % res)
        name = rest[1]
        extra = rest[2:]
        if not extra:
            if not _guided_create_available():
                return None
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, res, name)
        title = "Remote Access" if res == "remote-access" else "Internet Access"
        kv = v24.parse_kv_tokens(
            extra,
            allowed={"mode", "source", "destination", "service", "enabled"}
            | ({"proxy-users"} if res == "internet-access" else set()),
            resource=title,
            allowed_hint="source, destination, service, mode, enabled|disabled"
            + (", proxy-users" if res == "internet-access" else ""),
        )
        enabled = None
        if "enabled" in kv:
            enabled = str(kv["enabled"]).lower() in ("yes", "true", "1", "enabled")
        from drlink_control_cli import _run

        result = _run(
            v24.set_access_rule,
            plane,
            res,
            name,
            mode=kv.get("mode"),
            source=kv.get("source"),
            destination=kv.get("destination"),
            service=kv.get("service"),
            enabled=enabled,
            oneshot=True,
            **({"proxy_users": kv["proxy-users"]} if "proxy-users" in kv else {})
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("%s rule set: %s\n" % (res, name))
        return 0
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set ai-access <RULE> ...")
        name = rest[1]
        extra = rest[2:]
        if not extra:
            if not _guided_create_available():
                return None
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "ai-access", name)
        kv = v24.parse_kv_tokens(
            extra,
            allowed={"mode", "source", "destination", "permission", "paths", "enabled"},
            resource="AI Access",
            allowed_hint="source, destination, permission, paths, mode, enabled|disabled",
        )
        enabled = None
        if "enabled" in kv:
            enabled = str(kv["enabled"]).lower() in ("yes", "true", "1", "enabled")
        from drlink_control_cli import _run

        paths = None
        if "paths" in kv:
            paths = v24.parse_ai_paths_field(kv.get("paths"))
        result = _run(
            v24.set_ai_access_rule,
            plane,
            name,
            mode=kv.get("mode"),
            source=kv.get("source"),
            destination=kv.get("destination"),
            permission=kv.get("permission"),
            paths=paths,
            enabled=enabled,
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("AI Access rule set: %s\n" % name)
        return 0
    if res == "ai-identity":
        _require_server(plane, "AI Identities")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set ai-identity <NAME>")
        if len(rest) > 2:
            return _set_ai_account(plane, rest)
        name = rest[1]
        from drlink_v24_wizard import run_wizard

        return run_wizard(plane, "ai-identity", name)
    if res == "remote-service":
        _require_agent(plane)
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set remote-service <NAME> ...")
        name = rest[1]
        if not rest[2:]:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "remote-service", name)
        kv = v24.parse_kv_tokens(
            rest[2:],
            allowed={"destination", "service", "enabled"},
            resource="Remote Service",
            allowed_hint="destination, service, enabled|disabled",
        )
        enabled = None
        if "enabled" in kv:
            enabled = str(kv["enabled"]).lower() in ("yes", "true", "1", "enabled")
        reachable = v24.detect_server_reachable(plane, plane.root)
        result = v24.set_remote_service_agent(
            plane,
            name,
            destination=kv.get("destination"),
            service=kv.get("service"),
            enabled=enabled,
            oneshot=True,
            root=plane.root,
            server_reachable=reachable,
        )
        sys.stdout.write(v24.format_remote_service_view(result.get("view") or {"name": name, "destination": "-", "service": "-", "status": "HEALTHY", "endpoint": "-"}))
        return 0
    return None


def handle_unset(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    if res in v30cli.UNSET:
        _require_server(plane, res.replace("-", " ").title())
        return v30cli.unset(plane, rest)
    if _legacy_backend_resource(res):
        return None
    if res in ("remote-access", "internet-access", "ai-access") and len(rest) >= 2 and rest[1] == "policy":
        _require_server(plane, _policy_resource_label(res))
        from drlink_control_cli import _run

        result = _run(v24.reset_access_policy, plane, res)
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("%s policy reset.\nEffective access: ALLOW\n" % res)
        return 0
    if res == "network-object":
        _require_server(plane, "Network Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset network-object <NAME>")
        from drlink_control_cli import _run
        result = _run(v24.unset_network_object, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Network Object deleted: %s\n" % rest[1])
        return 0
    if res == "network-group":
        _require_server(plane, "Network Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset network-group <NAME>")
        from drlink_control_cli import _run
        result = _run(plane.unset_object_group, rest[1], public_label="Network Group")
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Network Group deleted: %s\n" % rest[1])
        return 0
    if res == "service-object":
        _require_server(plane, "Service Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset service-object <NAME>")
        from drlink_control_cli import _run
        result = _run(v24.unset_service_object, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Service Object deleted: %s\n" % rest[1])
        return 0
    if res == "service-group":
        _require_server(plane, "Service Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset service-group <NAME>")
        from drlink_control_cli import _run
        result = _run(v24.unset_service_group, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Service Group deleted: %s\n" % rest[1])
        return 0
    if res == "permission-object":
        _require_server(plane, "Permission Objects")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset permission-object <NAME>")
        from drlink_control_cli import _run
        result = _run(v24.unset_permission_object, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Permission Object deleted: %s\n" % rest[1])
        return 0
    if res == "permission-group":
        _require_server(plane, "Permission Groups")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset permission-group <NAME>")
        from drlink_control_cli import _run
        result = _run(v24.unset_permission_group, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Permission Group deleted: %s\n" % rest[1])
        return 0
    if res == "proxy-user":
        _require_server(plane, "Proxy Users")
        if len(rest) != 2:
            raise ControlPlaneError("Usage: unset proxy-user <USER>")
        from drlink_control_cli import _run
        from drlink_proxy_users import delete_proxy_user

        result = _run(delete_proxy_user, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Proxy User deleted: %s\n" % rest[1])
        return 0
    if res in ("remote-access", "internet-access"):
        _require_server(plane, _policy_resource_label(res))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset %s <RULE>|policy" % res)
        if len(rest) >= 3:
            return None
        from drlink_control_cli import _run

        result = _run(v24.unset_access_rule, plane, res, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Rule deleted: %s\n" % rest[1])
        return 0
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset ai-access <RULE>|policy")
        if len(rest) >= 3:
            return None
        row = plane.conn.execute(
            "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
        ).fetchone()
        if not row:
            cap = plane.conn.execute(
                "SELECT id FROM ai_access_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
            ).fetchone()
            if cap is not None:
                return None
            raise ControlPlaneError(v24.cli_error("Rule '%s' was not found." % rest[1]))
        from drlink_control_cli import _run

        result = _run(v24.unset_ai_access_rule, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("AI Access rule deleted: %s\n" % rest[1])
        return 0
    if res == "ai-identity":
        _require_server(plane, "AI Identities")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset ai-identity <NAME>")
        # Reference-safe via existing unset_ai_principal
        from drlink_control_cli import _run
        result = _run(plane.unset_ai_principal, rest[1], public_label="AI Identity")
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("AI Identity deleted: %s\n" % rest[1])
        return 0
    if res == "ai-connection":
        _require_server(plane, "AI Identities")
        if len(rest) != 2:
            raise ControlPlaneError(AI_ACCOUNT_USAGE)
        from drlink_mcp_accounts import disconnect

        disconnect(plane, connection_id=rest[1])
        sys.stdout.write(
            "Connection closed: %s\n\nThe person can ask to sign in again. To stop that too:\n"
            "  set ai-identity <NAME> disabled\n" % rest[1]
        )
        return 0
    if res == "managed-host":
        _require_server(plane, "Managed Hosts")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset managed-host <HOST>")
        from drlink_control_cli import _confirm_from_stdin
        from drlink_control_plane import ConfirmationRequired

        try:
            result = plane.unset_managed_host(rest[1])
        except ConfirmationRequired as exc:
            if _confirm_from_stdin(str(exc)):
                result = plane.unset_managed_host(rest[1], confirm=True)
            else:
                sys.stdout.write("Cancelled.\nNo changes were applied.\n")
                return 1
        host = (result.get("entity") or {}).get("name") or rest[1]
        sys.stdout.write("Managed Host removed: %s\n" % host)
        return 0
    if res == "remote-service":
        _require_agent(plane)
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset remote-service <NAME>")
        from drlink_control_cli import _confirm_from_stdin, _stdin_is_interactive

        name = rest[1]
        if not _stdin_is_interactive():
            sys.stderr.write(
                "ERROR: unset remote-service requires interactive confirmation.\n"
                "This deletes the Agent Remote Service and removes or queues removal of its Server publication.\n"
                "Run interactively and answer y.\n"
                "No changes were applied.\n"
            )
            return 1
        sys.stdout.write(
            "Delete Remote Service\n"
            "=====================\n\n"
            "Remote Service: %s\n"
            "This deletes the Agent configuration and removes or queues removal of its Server publication.\n\n"
            % name
        )
        if not _confirm_from_stdin("Continue? [y/N]:"):
            sys.stdout.write("Cancelled.\nNo changes were applied.\n")
            return 1
        reachable = v24.detect_server_reachable(plane, plane.root)
        v24.unset_remote_service_agent(
            plane, name, root=plane.root, server_reachable=reachable
        )
        sys.stdout.write(
            "Remote Service deleted: %s\n" % name
            if reachable
            else "Remote Service local configuration deleted: %s\nDeletion will synchronize when the Server is reachable.\n"
            % name
        )
        return 0
    return None


def handle_test(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    if res in v30cli.TEST:
        _require_server(plane, res.replace("-", " ").title())
        return v30cli.test(plane, rest)
    extra = rest[1:]
    if extra and not _v24_named_kv(extra):
        return None
    if res == "remote-access":
        _require_server(plane, "Remote Access policy")
        kv = v24.parse_kv_tokens(rest[1:])
        for req in ("source", "destination", "service"):
            if req not in kv:
                raise ControlPlaneError(
                    "Usage: test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>"
                )
        evaluation = v24.evaluate_selector_policy(
            plane,
            "remote",
            source_name=kv["source"],
            destination_name=kv["destination"],
            service_name=kv["service"],
        )
        sys.stdout.write(
            v24.format_policy_test(
                "remote",
                evaluation,
                {"source": kv["source"], "destination": kv["destination"], "service": kv["service"]},
            )
        )
        return 0
    if res == "internet-access":
        _require_server(plane, "Internet Access policy")
        kv = v24.parse_kv_tokens(
            rest[1:],
            allowed={"source", "destination", "service", "proxy-user"},
            resource="Internet Access test",
            allowed_hint="source, destination, service, proxy-user",
        )
        for req in ("source", "destination", "service"):
            if req not in kv:
                raise ControlPlaneError(
                    "Usage: test internet-access source <SOURCE> destination <DESTINATION> "
                    "service <SERVICE> [proxy-user <USER>]"
                )
        evaluation = v24.evaluate_selector_policy(
            plane,
            "internet",
            source_name=kv["source"],
            destination_name=kv["destination"],
            service_name=kv["service"],
            proxy_user=kv.get("proxy-user"),
        )
        sys.stdout.write(
            v24.format_policy_test(
                "internet",
                evaluation,
                {
                    "source": kv["source"],
                    "destination": kv["destination"],
                    "service": kv["service"],
                    "proxy_user": kv.get("proxy-user"),
                },
            )
        )
        return 0
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        kv = v24.parse_kv_tokens(
            rest[1:],
            allowed={"source", "destination", "permission", "path"},
            resource="AI Access test",
            allowed_hint="source, destination, permission, path",
        )
        for req in ("source", "destination", "permission"):
            if req not in kv:
                raise ControlPlaneError(
                    "Usage: test ai-access source <AI_IDENTITY> destination <DESTINATION> "
                    "permission <PERMISSION> [path <PATH>]"
                )
        evaluation = v24.test_ai_access_v24(
            plane,
            identity=kv["source"],
            destination=kv["destination"],
            permission=kv["permission"],
            path=kv.get("path"),
        )
        selectors = {
            "source": kv["source"],
            "destination": kv["destination"],
            "permission": kv["permission"],
        }
        if "path" in kv:
            selectors["path"] = kv["path"]
        sys.stdout.write(v24.format_policy_test("ai", evaluation, selectors))
        return 0
    return None

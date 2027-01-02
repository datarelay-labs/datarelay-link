#!/usr/bin/env python3
"""Public CLI handlers for the v2.4 canonical command surface."""
from __future__ import annotations

import sys
import threading
from contextlib import contextmanager
from typing import Optional

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane, last_contact
import drlink_v24 as v24
import drlink_web_publication as web_publication
import drlink_rule_expiry as rx

try:
    import frp_server_config as _scfg
except ImportError:  # pragma: no cover
    _scfg = None


def _verify_access_rule_runtime(
    plane: ControlPlane, resource: str, *, after: Optional[float] = None,
    expected_revision: Optional[int] = None, max_freshness_wait_seconds: float = 4.5, idle_ok: bool = False,
) -> Optional[str]:
    """Bounded post-commit observation, not a policy commit/rollback primitive.

    A generated policy JSON is not proof that a stopped or frozen enforcement
    process actually applies it. Test-root simulations have no systemd and
    are intentionally not promoted to live activation evidence.

    ``idle_ok``: nothing has to run, because no rule is left that lets anything through.
    """
    import os
    import subprocess
    from pathlib import Path

    root = getattr(plane, "root", None)
    if root not in (None, "", "/"):
        return None
    if str(os.environ.get("DRLINK_SKIP_ACTIVATION") or "").strip().lower() in (
        "1", "yes", "y", "true"
    ):
        # A testing override on a live Server cannot be presented as proof
        # of activation. Its policy commit may still have succeeded.
        return "runtime activation was explicitly skipped"

    def service_status(unit: str) -> str:
        try:
            result = subprocess.run(
                ["systemctl", "is-active", unit], capture_output=True,
                text=True, timeout=3, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unavailable"
        return (result.stdout or "").strip() if result.returncode == 0 else (
            (result.stdout or "").strip() or "inactive"
        )

    if resource == "internet-access" and after is not None:
        # Egress workers asynchronously reload canonical policy from SQLite.
        # A previously healthy effective.json and an active unit are NOT proof
        # that this just-committed rule was observed. Wait for post-commit
        # snapshots from each active datapath, then revalidate contents and
        # required TCP listeners. The wait is bounded and fails closed.
        import time
        http_status = service_status("drlink-egress.service")
        tcp_status = service_status("drlink-tcp-egress.service")
        if http_status != "active" and tcp_status != "active":
            return None if idle_ok else "drlink-egress is %s; drlink-tcp-egress is %s" % (
                http_status, tcp_status
            )
        paths = []
        if http_status == "active":
            paths.append("/run/drlink/egress/effective.json")
        if tcp_status == "active":
            paths.append("/run/drlink/tcp-egress/effective.json")
        until = time.monotonic() + max(0.0, max_freshness_wait_seconds)
        while True:
            try:
                if expected_revision is None:
                    refreshed = all(Path(path).stat().st_mtime >= after for path in paths)
                else:
                    import json
                    refreshed = all(
                        int(json.loads(Path(path).read_text(encoding="utf-8")).get("policy_generation", -1))
                        >= expected_revision for path in paths
                    )
            except (OSError, ValueError, TypeError, AttributeError):
                refreshed = False
            if refreshed:
                # Recheck unit state, worker health and every expected listener
                # AFTER the generation-freshness barrier.
                return _verify_access_rule_runtime(plane, resource, idle_ok=idle_ok)
            if time.monotonic() >= until:
                return "effective policy snapshots were not refreshed after the rule was saved"
            time.sleep(0.25)

    if resource == "remote-access":
        status = service_status("drlink-access.service")
        if status != "active":
            return "drlink-access is %s" % status
        try:
            import json
            import urllib.request
            config_path = Path("/etc/drlink/config.json")
            cfg = json.loads(config_path.read_text(encoding="utf-8"))
            addr = str(cfg.get("access_plugin_addr") or "127.0.0.1:6101")
            # Health probes are loopback-only, even if service binds 0.0.0.0.
            port = int(addr.rsplit(":", 1)[-1])
            if not (1 <= port <= 65535):
                return "access plugin health port is invalid"

            def health():
                with urllib.request.urlopen("http://127.0.0.1:%d/healthz" % port, timeout=2) as response:
                    if response.getcode() != 200:
                        raise OSError(response.getcode())
                    return json.loads(response.read().decode("utf-8"))

            seen = health()
            if after is None:
                return None
            # New connections follow the change at once. The open ones do when a comparison that began later is done.
            import time
            until = time.monotonic() + max(0.0, max_freshness_wait_seconds)
            while True:
                state = seen.get("revocation") or {}
                if state.get("state") == "unavailable":
                    return "open connections that lost their access may continue (%s)" % state.get("reason")
                if state.get("state") == "ok" and (state.get("checked_at") or 0) >= after:
                    return None
                if time.monotonic() >= until:
                    return "open connections that lost their access may continue (%s)" % (
                        state.get("reason") or "they were not compared with the change in time")
                time.sleep(0.25)
                seen = health()
        except Exception:
            return "access plugin /healthz failed"

    # Systemd being active is not proof of a bound listener or healthy policy:
    # tcp-egress intentionally keeps its supervisor alive after an individual
    # relay bind fails. Inspect the effective snapshots written by the real
    # policy workers rather than treating their service units as an ACK.
    http_status = service_status("drlink-egress.service")
    tcp_status = service_status("drlink-tcp-egress.service")
    if http_status != "active" and tcp_status != "active":
        return "drlink-egress is %s; drlink-tcp-egress is %s" % (
            http_status, tcp_status
        )

    import json
    def effective(path: str, healthy_key: str) -> tuple[Optional[dict], Optional[str]]:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get(healthy_key) is not True:
                return None, "Internet Access effective policy is unhealthy"
            return data, None
        except (OSError, ValueError, TypeError):
            return None, "Internet Access effective policy evidence is missing or unreadable"

    if http_status == "active":
        _doc, failure = effective("/run/drlink/egress/effective.json", "policy_healthy")
        if failure:
            return "HTTP egress: %s" % failure
        try:
            if not 1 <= int(_doc.get("listen_port")) <= 65535:
                return "HTTP egress has no valid effective listener"
        except (TypeError, ValueError, OverflowError):
            return "HTTP egress has no valid effective listener"

    if tcp_status == "active":
        tcp_doc, failure = effective("/run/drlink/tcp-egress/effective.json", "healthy")
        if failure:
            return "Fixed TCP egress: %s" % failure
    else:
        tcp_doc = None

    # The TCP supervisor can remain active with zero bound relay sockets.
    # A live policy is not active when its desired Fixed TCP listener is absent,
    # even if an unrelated HTTP egress unit is healthy.
    try:
        from drlink_runtime_policy import list_enabled_fixed_tcp
        required_relays = list_enabled_fixed_tcp(plane)
    except Exception:
        return "Fixed TCP relay expectations cannot be verified"
    if required_relays:
        if tcp_status != "active" or tcp_doc is None:
            return "Fixed TCP egress service is not active"
        listeners = {
            (str(item.get("relay_id")), str(item.get("listen")))
            for item in (tcp_doc.get("listeners") or [])
            if isinstance(item, dict)
        }
        for rid, relay in required_relays.items():
            address = str(relay.get("listen_addr") or "0.0.0.0")
            expected = "%s:%s" % (address, relay["listen_port"])
            if (str(rid), expected) not in listeners:
                return "Fixed TCP relay %s has no verified live listener" % rid
    elif http_status != "active" and not idle_ok:
        return "No active HTTP egress or configured Fixed TCP listeners"
    return None


def policy_change_result(plane: ControlPlane, resources, what: str) -> int:
    """0 when the running services apply the policy that was just stored; 1 with the reason otherwise."""
    import time
    code = 0
    after = time.time()
    for resource in resources:
        if resource == "ai-access":
            continue  # read from the database for every request
        family = "internet" if resource == "internet-access" else "remote"
        policy = v24.get_access_policy(plane, family)
        idle = str(policy["enforcement"]).lower() != "enabled" or not plane.conn.execute(
            "SELECT 1 FROM policy_rules WHERE plane = ? AND enabled = 1", (family,)).fetchone()
        reason = _verify_access_rule_runtime(
            plane, resource, after=after,
            expected_revision=plane.current_revision() if resource == "internet-access" else None,
            idle_ok=idle)
        if reason:
            code = 1
            sys.stderr.write(
                "ERROR: %s, but it was NOT verified that the running %s uses it: %s.\n"
                "The change stays saved; the earlier policy may still apply.\n"
                "Run: sudo drlink system diagnostics\n" % (what, _policy_resource_label(resource), reason))
    return code


def _access_rule_activation_result(plane: ControlPlane, resource: str, name: str) -> int:
    if resource == "internet-access":
        # Capture the observation barrier only AFTER the DB mutation returns.
        import time
        reason = _verify_access_rule_runtime(plane, resource, after=time.time())
    else:
        import time
        reason = _verify_access_rule_runtime(plane, resource, after=time.time())
    if reason:
        sys.stderr.write(
            "ERROR: %s rule '%s' was saved, but live activation was NOT verified: %s.\n"
            "Changes remain saved; do not assume that access is enforced or available.\n"
            "Run: sudo drlink system diagnostics\n"
            % (resource, name, reason)
        )
        return 1
    sys.stdout.write("%s Rule set: %s\n" % (_policy_resource_label(resource).replace(" policy", ""), name))
    state = str(v24.get_access_policy(plane, v24._plane_key(resource))["enforcement"] or "enabled").lower()
    if state != "enabled":
        sys.stdout.write("The Rules do not decide now:\n%sTo let them decide: sudo drlink set %s %s\n" % (
            v24.access_state_lines(state), resource, "enforcement enforce" if state == "bypassed" else "enabled"))
    if resource == "internet-access":
        sys.stdout.write(v24.internet_rule_shared_address_note(plane, name))
    return 0


def _verify_referenced_selector_runtime(plane: ControlPlane, references, what: str) -> int:
    resources = sorted({
        "remote-access" if ref.get("plane") == "remote" else "internet-access"
        for ref in references if ref.get("kind") == "policy" and ref.get("plane") in ("remote", "internet")
    })
    return policy_change_result(plane, resources, what) if resources else 0


def credential_word(principal) -> str:
    status = str(principal["credential_status"] or "")
    if not principal["enabled"] and status.lower() != "revoked":
        return "DISABLED"
    return "VERIFIED" if status.lower() in ("verified", "active", "configured", "ok") else status or "UNBOUND"


def _presence_word(connectivity: str) -> str:
    return {"connected": "Connected", "stale": "Stale", "revoked": "Revoked",
            "registered": "Registered, waiting for the first heartbeat"}.get(connectivity, "Disconnected")


def _agent_operation_progress(message: str) -> None:
    if sys.stderr.isatty():
        print(message, file=sys.stderr, flush=True)


@contextmanager
def _agent_operation_wait_progress(operation: str, *, interval_seconds: float = 15.0):
    """TTY-only heartbeat for potentially slow Agent/Server mutations.

    This is operator feedback, NOT confirmation that a remote mutation
    succeeded, and does not loosen timeout, rollback, or security behavior.
    """
    stream = sys.stderr
    if not stream.isatty():
        yield
        return
    completed = threading.Event()

    def heartbeat():
        while not completed.wait(interval_seconds):
            try:
                print(
                    "%s is still in progress. Server connectivity may be delayed. "
                    "Do not repeat the command; verify the final result and use "
                    "show remote-service / system diagnostics for recovery."
                    % operation,
                    file=stream,
                    flush=True,
                )
            except (OSError, ValueError):
                return

    worker = threading.Thread(
        target=heartbeat, name="drlink-agent-operation-progress", daemon=True
    )
    worker.start()
    try:
        yield
    finally:
        completed.set()
        worker.join(timeout=0.5)


def _public_endpoint_host(plane: ControlPlane, stored: str = "") -> str:
    stored = str(stored or "").strip()
    if stored and stored not in ("drlink.local", "localhost", "127.0.0.1", "::1"):
        return stored
    if _scfg is not None:
        resolved = _scfg.resolve_public_endpoint_host(root=getattr(plane, "root", None), fallback="")
        if resolved:
            return resolved
    return stored or "pending"


def _connection_host(value):
    """Accept only a host token, never executable shell or URL syntax."""
    import ipaddress
    import re

    host = str(value or "").strip()
    if host in ("", "-", "pending", "unconfigured"):
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(ipaddress.ip_address(host)) if "%" not in host else None
    except ValueError:
        from frp_hostname import normalize_stored_public_hostname
        try:
            return normalize_stored_public_hostname(host)
        except ValueError:
            return host if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", host) else None


def _connection_protocol(*, service_type=None, object_type=None, application=None,
                         object_name=None, target_port=None):
    """Display-only classification; never changes publication or policy."""
    if object_type is not None and object_type not in ("tcp", "fixed-tcp"):
        return None
    if application in ("http", "https"):
        return application
    if service_type in ("ssh", "http", "https", "rdp"):
        return service_type
    # Built-in SSH/RDP objects use generic TCP application metadata.
    standard = {22: "ssh", 80: "http", 443: "https", 3389: "rdp"}
    try:
        port = int(target_port)
    except (TypeError, ValueError):
        return None
    protocol = standard.get(port)
    if protocol in ("ssh", "rdp") and str(object_name or "").casefold() == protocol:
        return protocol
    # Legacy unclassified TCP services have no application metadata.
    # Standard origin ports are a presentation hint, not verified intent.
    return protocol if application is None and object_type in (None, "tcp", "fixed-tcp") else None


def _connection_display(host, port, protocol=None, *, pending=False):
    if pending or port is None:
        return "Pending allocation"
    address = _connection_host(host)
    try:
        port = int(port)
    except (TypeError, ValueError):
        return "-"
    if not address or not 1 <= port <= 65535:
        return "-"
    authority = "[" + address + "]" if ":" in address else address
    endpoint = "%s:%d" % (authority, port)
    if protocol == "ssh":
        return "ssh -p %d <username>@%s" % (port, address)
    if protocol in ("http", "https"):
        return "%s://%s" % (protocol, endpoint)
    if protocol == "rdp":
        return "mstsc /v:%s" % endpoint
    return endpoint


def _fqdn_connection_display(host, intent):
    """Render the proposed public scheme, not the origin application."""
    import json
    from frp_hostname import normalize_stored_public_hostname
    try:
        if isinstance(intent, str):
            intent = json.loads(intent)
        scheme = intent["public_scheme"]
        address = normalize_stored_public_hostname(host)
        if scheme in ("http", "https") and address:
            return "%s://%s" % (scheme, address)
    except (KeyError, TypeError, ValueError):
        return "-"
    return "-"


def _agent_connection_display(plane, row):
    import json
    catalog = plane.conn.execute(
        "SELECT payload FROM agent_object_catalog WHERE kind='service-object' "
        "AND name=? COLLATE NOCASE", (row["service_object"],)
    ).fetchone()
    if catalog:
        try:
            obj = json.loads(catalog["payload"])
            if not isinstance(obj, dict):
                obj = {}
        except (TypeError, ValueError):
            obj = {}
    else:
        local = v24.get_service_object(plane, row["service_object"])
        obj = dict(local) if local else {}
    protocol = _connection_protocol(object_type=obj.get("type"),
        application=obj.get("application"), object_name=row["service_object"],
        target_port=obj.get("port"))
    return _connection_display(_public_endpoint_host(plane, row["endpoint_host"]),
        row["endpoint_port"], protocol, pending=bool(row["pending_allocation"]))


_SSH_NOTE = (
    "SSH: replace <username> with an account of the target machine. That machine checks the login with its own accounts, keys "
    "and passwords, as in a direct connection; Link neither creates nor changes them. On the first connection compare the host "
    "key with the one of that machine. \"Permission denied\" is the answer of its SSH server (add your key with -i <KEY FILE>); "
    "a connection that is closed before any login was refused by Remote Access or did not reach the machine.\n"
)
# For the lists of the Server: who looks there after a refused login needs to know which side refused it.
_SSH_LIST_NOTE = (
    "SSH: <username> is an account of the target machine, which checks the login itself (key or password), as in a direct "
    "connection. \"Permission denied\" is its answer; a connection that closes before any login was refused by Remote Access "
    "or did not reach it.\n"
)
_CONNECTION_DISPLAY_NOTE = (
    "An address shown as ssh, http or https can be a guess from the port; the application itself was not checked. "
    "INGRESS_READY means that visitors reach the name, UNVERIFIED that the Server serves it but that this was not "
    "confirmed from outside, PENDING_INGRESS that the Server does not serve it yet. "
    "Status does not verify target application availability.\n"
)


def _fqdn_status(states, row, outside):
    import drlink_web_check
    state = states.get(row["id"], ("PENDING_INGRESS", ""))[0]
    if state == "INGRESS_READY" and (outside.get(row["public_hostname"]) or {}).get("state") != drlink_web_check.VERIFIED:
        return "UNVERIFIED"
    return state


_SERVICE_ROWS = (
    "SELECT s.*, c.label AS host_label, c.hostname AS host_name, m.destination_name, "
    "m.status AS service_status, m.pending_allocation, m.runtime_verified, "
    "o.name AS object_name, o.type AS object_type, o.application AS object_application "
    "FROM published_services s JOIN clients c ON c.id=s.client_id "
    "LEFT JOIN remote_service_meta m ON m.service_id=s.id "
    "LEFT JOIN service_objects o ON o.id=m.service_object_id WHERE s.released=0 "
)


def service_view(plane, client, row, states, outside, host):
    """(endpoint, status) of one published service, the same in every list."""
    if row["publication_mode"] == "fqdn":
        return (_fqdn_connection_display(row["public_hostname"], row["publication_intent_json"]),
                _fqdn_status(states, row, outside))
    protocol = _connection_protocol(service_type=row["service_type"], object_type=row["object_type"],
                                    application=row["object_application"], object_name=row["object_name"],
                                    target_port=row["target_port"])
    return (_connection_display(host, row["public_port"], protocol, pending=bool(row["pending_allocation"])),
            v24.inventory_remote_service_status(
                plane, client, enabled=bool(row["enabled"]), stored_status=row["service_status"] or "",
                runtime_verified=bool(row["runtime_verified"])))


def published_host(plane):
    try:
        return _public_endpoint_host(plane)
    except _scfg.ConfigError:
        return "unconfigured"


def _show_web_readiness(plane, states, rows):
    """Why a displayed FQDN row is not published, or that it is, and whether visitors reach it."""
    import drlink_web_check
    from drlink_web_names import names
    outside, renamed = web_publication.external(plane), names(plane)
    selected = [r for r in rows if r["publication_mode"] == "fqdn"]
    if not selected:
        return
    sys.stdout.write("\nFQDN publication:\n")
    for row in selected:
        detail = states.get(row["id"], ("", ""))[1] or "Desired state disabled."
        sys.stdout.write("  %s (%s): %s\n" % (row["name"], row["public_hostname"], " ".join(str(detail).split())[:400]))
        if states.get(row["id"], ("",))[0] != "DISABLED":
            seen = outside.get(row["public_hostname"]) or {}
            sys.stdout.write("    From outside: %s\n" % drlink_web_check.describe(seen))
            if seen.get("advice"):
                sys.stdout.write("    To do: %s\n" % seen["advice"])
        for old in (renamed.get(row["id"]) or {}).get("previous", ()):
            sys.stdout.write("    Replaces %s, which works until this name is verified.\n" % old["hostname"])


class _CatalogRead:
    """One signed Server catalog read shared by a single `show` invocation.

    The result, or the exception, is remembered so the pending-reservation view
    and the management-identity check agree and never trigger a second request.
    """

    def __init__(self, plane):
        self._plane = plane
        self._done = False
        self._value = None
        self._error = None

    def __call__(self):
        if not self._done:
            import drlink_mgmt_sync as mgmt
            self._done = True
            try:
                self._value = mgmt.fetch_server_catalog(self._plane.root)
            except Exception as exc:
                self._error = exc
        if self._error is not None:
            raise self._error
        return self._value


def _observe_pending_for_show(plane, read):
    """Return (records, denied).

    Only an *unavailable* Server (handled inside observe_pending_web_agent_records)
    may fall back to the cached reservations. An authentication, TLS or malformed
    response is a denial: the cache is NOT presented as current, nothing from the
    error is shown, and the caller keeps the fail-closed DEGRADED projection.
    """
    import drlink_mgmt_sync as mgmt
    try:
        return v24.observe_pending_web_agent_records(plane, read_catalog=read), False
    except mgmt.MgmtSyncError:
        return [], True


_PENDING_DENIED_NOTE = (
    "Note: Server reservations could not be verified because Server management "
    "access was refused. Run 'system diagnostics' on this Agent.\n"
)


def _agent_authenticated_management(plane, runtime_level, read=None):
    """One bounded signed Server catalog read before projecting Agent HEALTHY.

    Link Control connection success is not evidence of an enrolled management identity.
    The signed Server GET rejects unknown/revoked Managed Hosts and validates
    the returned response. Do not expose private authentication errors.
    """
    if runtime_level != 'Healthy':
        return None
    import drlink_mgmt_sync as mgmt
    if not mgmt.use_live_mgmt_path(plane.root):
        # Explicit local/fault-injection management mode has no remote claim.
        return None
    try:
        catalog = (read or (lambda: mgmt.fetch_server_catalog(plane.root)))()
        return (
            isinstance(catalog, dict)
            and isinstance(catalog.get('managedHosts'), list)
            and bool(catalog['managedHosts'])
        )
    except Exception:
        # Fail closed: revoked/unknown identity, TLS failure, network outage,
        # or unverifiable response must not project public HEALTHY.
        return False


def _agent_service_status(plane, row, runtime_level, management_verified=None):
    if not row['enabled']:
        return 'DISABLED'
    from drlink_agent_lifecycle import load_lifecycle_intent
    if load_lifecycle_intent(plane.root) == 'paused':
        return 'PAUSED'
    stored = str(row['status'] or 'DEGRADED')
    if stored == 'HEALTHY':
        if (
            not row['runtime_verified']
            or runtime_level != 'Healthy'
            or management_verified is False
        ):
            return 'DEGRADED'
        # The global FRP service and Server management identity can both be
        # healthy while this particular Remote Service proxy is missing.
        # Verify the current per-proxy generation before presenting HEALTHY.
        # Do not infer local target reachability when optional Target Health
        # Check is disabled; that is a separate, explicitly scoped signal.
        from drlink_v24_runtime import verified_remote_service_status
        try:
            status, _reason = verified_remote_service_status(
                plane, row['name'], root=plane.root
            )
        except Exception:
            # A failed proof must never make an operator-facing status green.
            return 'DEGRADED'
        if status != 'HEALTHY':
            return 'DEGRADED'
    return stored


def agent_service_views(plane, rows, read=None):
    """(row, endpoint, status) of Remote Services on an Agent; the Server is asked once for all."""
    level = _agent_runtime_level(plane)
    verified = (_agent_authenticated_management(plane, level, read)
                if any(row["enabled"] and str(row["status"]).upper() == "HEALTHY" for row in rows) else None)
    for row in rows:
        yield row, _agent_connection_display(plane, row), _agent_service_status(plane, row, level, verified)


def _agent_runtime_level(plane):
    level = v24.probe_agent_runtime_unit(root=plane.root).get('level')
    if level == 'Healthy':
        from drlink_v24_runtime import _current_runtime_ready
        if not _current_runtime_ready(plane.root, '', {}):
            return 'Warning'
    return level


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
    return mapping.get(res, _title(res))


def _title(resource: str) -> str:
    return resource.replace("-", " ").title().replace("Ai ", "AI ")


def _require_server(plane: ControlPlane, resource: str) -> None:
    if _role(plane) == "agent":
        raise ControlPlaneError(v24.role_error_server_resource(resource))


def _require_agent(plane: ControlPlane) -> None:
    if _role(plane) == "server":
        raise ControlPlaneError(v24.role_error_agent_resource())


def _legacy_backend_resource(res: str) -> bool:
    """True when a non-canonical noun still has a working backend implementation.

    Discovery omits these names. Explicit invocation falls through to the
    control-plane backend rather than hard-failing operators and MCP tests.
    """
    return res in OBSOLETE


def _guided_create_available() -> bool:
    from drlink_v24_wizard import wizard_available

    return wizard_available()


def handle_show(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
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
        if len(rest) > 3:
            raise ControlPlaneError(v24.cli_error(
                "Unexpected arguments after network-object selector.",
                expected="  show network-object <OBJECT> [references]",
            ))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show network-object <OBJECT>\nFind an identifier: show network-objects")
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
            "Network Object: %s\nType : %s\nValue: %s\nConfiguration revision: %d\n"
            % (payload["name"], v24.display_network_type(payload["type"]),
               values[0] if values else "-", plane.current_revision())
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
        if len(rest) > 3:
            raise ControlPlaneError(v24.cli_error(
                "Unexpected arguments after network-group selector.",
                expected="  show network-group <GROUP> [references]",
            ))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show network-group <GROUP>\nFind an identifier: show network-groups")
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
        if len(rest) > 3:
            raise ControlPlaneError(v24.cli_error(
                "Unexpected arguments after service-object selector.",
                expected="  show service-object <SERVICE> [references]",
            ))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show service-object <SERVICE>\nFind an identifier: show service-objects")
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
        if sobj["application"] is not None:
            sys.stdout.write("Application : %s\n" % sobj["application"])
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
        if len(rest) > 3:
            raise ControlPlaneError(v24.cli_error(
                "Unexpected arguments after service-group selector.",
                expected="  show service-group <GROUP> [references]",
            ))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show service-group <GROUP>\nFind an identifier: show service-groups")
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
            raise ControlPlaneError("Usage: show permission-object <PERMISSION>\nFind an identifier: show permission-objects")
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
            raise ControlPlaneError("Usage: show permission-group <GROUP>\nFind an identifier: show permission-groups")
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
    if res == "managed-services":
        _require_server(plane, "Managed Services")
        if len(rest) != 1:
            raise ControlPlaneError("Usage: show managed-services")
        # Use the same authoritative publications and status calculation as
        # the per-host view. Include disabled/reserved mappings, not releases.
        rows = plane.conn.execute(
            _SERVICE_ROWS + "ORDER BY s.public_port IS NULL, s.public_port, "
            "COALESCE(c.label,c.hostname,c.id), s.name, s.id"
        ).fetchall()
        states = web_publication.status(plane)
        outside = web_publication.external(plane)
        if not rows:
            sys.stdout.write("No Managed Services configured.\n")
            return 0
        host = published_host(plane)
        def endpoint(address, port):
            address = str(address or "-")
            if ":" in address and not address.startswith("["):
                address = "[" + address + "]"
            return "%s:%s" % (address, port) if port is not None else "-"
        columns = ("PUBLIC ENDPOINT", "MANAGED HOST", "SERVICE", "TARGET", "STATUS")
        table = []
        clients = {}
        for row in rows:
            cid = row["client_id"]
            if cid not in clients:
                clients[cid] = plane.conn.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
            public, status = service_view(plane, clients[cid], row, states, outside, host)
            table.append((public, row["host_label"] or row["host_name"] or cid[:8], row["name"], endpoint(row["target_host"], row["target_port"]), status))
        widths = [max(len(str(value[i])) for value in [columns] + table) for i in range(len(columns))]
        for line in [columns] + table:
            sys.stdout.write("  ".join(str(value).ljust(widths[i]) for i, value in enumerate(line)).rstrip() + "\n")
        sys.stdout.write("\nTotal: %d Managed Services\nChange one: sudo drlink set managed-host\n" % len(table))
        if any(line[0].startswith("ssh ") for line in table):
            sys.stdout.write(_SSH_LIST_NOTE)
        sys.stdout.write(_CONNECTION_DISPLAY_NOTE)
        _show_web_readiness(plane, states, rows)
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
        sys.stdout.write(
            "%-32s  %-24s  %-24s  %s\n"
            % ("HOST ID", "NAME", "HOSTNAME", "STATUS")
        )
        for row in rows:
            sys.stdout.write(
                "%-32s  %-24s  %-24s  %s\n"
                % (
                    row["id"],
                    row["label"] or row["hostname"] or row["id"][:8],
                    row["hostname"] or "-",
                    plane.managed_host_connectivity(row),
                )
            )
        sys.stdout.write(
            "\nNext: show managed-host <HOST-ID>\n"
            "      show managed-host <HOST-ID> remote-services\n"
        )
        return 0
    if res == "managed-host":
        _require_server(plane, "Managed Hosts")
        if len(rest) < 2:
            raise ControlPlaneError(
                "Usage: show managed-host <HOST>\n"
                "Find a HOST ID: show managed-hosts\n"
                "Inspect services: show managed-host <HOST> remote-services"
            )
        if rest[2:4] == ["remote-services", "moves"] and len(rest) == 4:
            owner = plane.require_client(rest[1])["id"]
            host_selector = plane.host_selector(owner)
            found = False
            for move in web_publication.move_states(plane, owner):
                found = True
                import drlink_web_check
                seen = web_publication.external(plane).get(move["hostname"]) or {}
                sys.stdout.write("%s: Port %s and %s (%s)\n  From outside: %s\n%s  %s\n%s\n" % (
                    move["name"], move["port"], move["hostname"], move["state"], drlink_web_check.describe(seen),
                    "  To do: %s\n" % seen["advice"] if seen.get("advice") else "",
                    move.get("problem") or "Both work.",
                    "Finishing: the Agent is removing the Port." if move.get("cancelling") else
                    "Finish or cancel: set managed-host %s remote-service %s move finish|cancel" % (host_selector, move["name"])))
            if not found:
                sys.stdout.write("No Remote Service of this host is being moved to a hostname.\n")
            return 0
        syntax = "  show managed-host <HOST> [remote-services|agent|addresses]"
        if len(rest) > 3:
            raise ControlPlaneError(v24.cli_error(
                "Unexpected arguments after Managed Host selector.", expected=syntax,
            ))
        view = rest[2] if len(rest) > 2 else "overview"
        if view not in ("overview", "remote-services", "agent", "addresses"):
            recovery = syntax
            if view == "references":
                recovery += (
                    "\n  show network-object <NAME> references"
                    "\nUse the Managed Host's Network Object name on the Server."
                )
            raise ControlPlaneError(v24.cli_error(
                "Unknown Managed Host view '%s'." % view, expected=recovery,
            ))
        client = plane.require_client(rest[1])
        if view == "remote-services":
            states = web_publication.status(plane)
            outside = web_publication.external(plane)
            services = plane.conn.execute(
                _SERVICE_ROWS + "AND s.client_id = ? ORDER BY s.name", (client["id"],)).fetchall()
            host = published_host(plane)
            if not services:
                sys.stdout.write(
                    "No Remote Services reported for this Managed Host.\n"
                    "On the Agent Host, inspect: show remote-services\n"
                )
            else:
                sys.stdout.write("%-18s %-14s %-10s %-24s %-32s %s\n" % (
                    "NAME", "DESTINATION", "SERVICE", "ENDPOINT", "HOSTNAME", "STATUS"))
            ssh = False
            for s in services:
                endpoint, status = service_view(plane, client, s, states, outside, host)
                ssh = ssh or endpoint.startswith("ssh ")
                sys.stdout.write(
                    "%-18s %-14s %-10s %-24s %-32s %s\n"
                    % (
                        s["name"],
                        s["destination_name"] or "-",
                        s["object_name"] or "-",
                        endpoint,
                        s["public_hostname"] or "-",
                        status,
                    )
                )
            if ssh:
                sys.stdout.write(_SSH_LIST_NOTE)
            if services:
                sys.stdout.write(_CONNECTION_DISPLAY_NOTE)
                _show_web_readiness(plane, states, services)
            latest = {}
            for request in v24.managed_remote_service_requests(plane, client["id"]):
                latest.setdefault(request["name"].lower(), request)
            if latest:
                sys.stdout.write("\nRemote Service requests (latest per name):\n")
                for request in latest.values():
                    sys.stdout.write("  %s  %s  %s  %s%s\n" % (
                        request["id"], request["name"], request["operation"], request["status"],
                        (" (" + request["reason"] + ")") if request["reason"] else ""))
                    explanation = v24.managed_remote_service_failure_explanation(
                        plane, client["id"], request)
                    if explanation:
                        sys.stdout.write("      %s\n" % explanation)
            capabilities = v24.managed_request_capabilities(plane, client["id"])
            if "epoch_v1" not in capabilities:
                sys.stdout.write("\nLast reported protocol: legacy or unknown; epoch protection not guaranteed.\n")
            else:
                sys.stdout.write("\nLast reported protocol: %s (not proof of earlier deliveries).\n" %
                                 ", ".join(capabilities))
            sys.stdout.write("\nNext: set managed-host %s remote-service <NAME>\n" % client["id"])
            return 0
        if view == "agent":
            host_label = client["label"] or client["hostname"] or client["id"][:8]
            connectivity = plane.managed_host_connectivity(client)
            connection = _presence_word(connectivity)
            last_seen = last_contact(client) or "Never"
            lines = [
                "Managed Host Agent: %s" % host_label,
                "Connection   : %s" % connection,
                "Host status  : %s" % connectivity,
                "AI executor  : %s" % plane.ai_executor_status(client),
                "Last seen    : %s" % last_seen,
                "Agent version: Not reported to Server",
                "Source HEAD  : Not reported to Server",
                "Relay Engine (FRP): Not reported to Server",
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
                    % (a.get("address") or "-", a.get("scope") or "-", a.get("interface") or "-")
                )
            return 0
        connectivity = plane.managed_host_connectivity(client)
        sys.stdout.write(
            "Managed Host: %s\nHost ID: %s\nHostname: %s\nStatus: %s\n"
            "Agent: %s\nAI executor: %s\n\n"
            "Next: show managed-host %s remote-services\n"
            "      show managed-host %s addresses\n"
            % (
                client["label"] or client["hostname"] or client["id"][:8],
                client["id"],
                client["hostname"] or "-",
                connectivity,
                _presence_word(connectivity),
                plane.ai_executor_status(client),
                client["id"],
                client["id"],
            )
        )
        from drlink_ai_readiness import show_host_access
        sys.stdout.write(show_host_access(plane, client))
        return 0
    if res in ("ai-identities",):
        _require_server(plane, "AI Identities")
        from drlink_control_plane import OAUTH_UNBOUND_PRINCIPAL
        rows = plane.conn.execute(
            "SELECT name, enabled, credential_status FROM ai_principals WHERE name!=? ORDER BY name", (OAUTH_UNBOUND_PRINCIPAL,)
        ).fetchall()
        if not rows:
            sys.stdout.write("No AI Identities configured.\n")
            return 0
        for p in rows:
            sys.stdout.write("%s %s\n" % (p["name"], credential_word(p)))
        return 0
    if res == "ai-identity":
        _require_server(plane, "AI Identities")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show ai-identity <IDENTITY>\nFind an identifier: show ai-identities")
        p = plane.get_principal(rest[1])
        if not p:
            raise ControlPlaneError(v24.cli_error("AI Identity '%s' was not found." % rest[1]))
        status = credential_word(p)
        sys.stdout.write("AI Identity : %s\nStatus      : %s\nEnabled     : %s\n" % (p["name"], status, "YES" if p["enabled"] else "NO"))
        _show_identity_access(plane, p)
        return 0
    if res == "remote-access":
        _require_server(plane, "Remote Access policy")
        return _show_policy(plane, "remote", rest)
    if res == "internet-access":
        _require_server(plane, "Internet Access policy")
        return _show_policy(plane, "internet", rest)
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        # A named rule is always shown with its impact; the word is accepted as on the other policies.
        if len(rest) > 3 or (len(rest) == 3 and rest[2] != "impact"):
            raise ControlPlaneError("Usage: show ai-access [RULE [impact]]")
        return _show_ai_policy(plane, rest[:2])
    if res == "ai-access-log":
        _require_server(plane, "AI Access Log")
        return _show_ai_log(plane, rest[1:])
    if res in ("remote-services",):
        _require_agent(plane)
        read = _CatalogRead(plane)
        pending, denied = _observe_pending_for_show(plane, read)
        observed = _agent_web_running(plane) if pending else {}
        for record in pending:
            _print_pending_web(record,observed=observed)
        if denied:
            sys.stdout.write(_PENDING_DENIED_NOTE)

        rows = list(
            plane.conn.execute(
                "SELECT * FROM agent_remote_services WHERE delete_pending = 0 ORDER BY name"
            )
        )
        if not rows:
            if not pending:
                sys.stdout.write("No Remote Services configured.\n")
            return 0
        sys.stdout.write("%-18s %-14s %-10s %-24s %-28s %s\n" % (
            "NAME", "DESTINATION", "SERVICE", "ENDPOINT", "HOSTNAME", "STATUS"))
        for row, endpoint, status in agent_service_views(plane, rows, read):
            sys.stdout.write(
                "%-18s %-14s %-10s %-24s %-28s %s\n"
                % (row["name"], row["destination"], row["service_object"], endpoint,
                   (row["public_hostname"] if "public_hostname" in row.keys() else None) or "-", status)
            )
        sys.stdout.write(
            "Note: Status verifies the Agent connection, not application availability at the target.\n"
        )
        sys.stdout.write(_CONNECTION_DISPLAY_NOTE)
        return 0
    if res == "remote-service":
        _require_agent(plane)
        if len(rest) < 2:
            raise ControlPlaneError("Usage: show remote-service <NAME>\nFind an identifier: show remote-services")
        read = _CatalogRead(plane)
        records, denied = _observe_pending_for_show(plane, read)
        pending = next((r for r in records if r["name"].casefold()==rest[1].casefold()),None)
        if pending:
            _print_pending_web(pending,observed=_agent_web_running(plane))
            return 0
        row = plane.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (rest[1],)
        ).fetchone()
        if (not row or row["delete_pending"]) and denied:
            import drlink_mgmt_sync as mgmt
            if any(r["name"].casefold() == rest[1].casefold()
                   for r in mgmt.cached_pending_web_publications(plane)):
                raise ControlPlaneError(v24.cli_error(
                    "Remote Service '%s' could not be verified: Server management access was refused. "
                    "Run 'system diagnostics' on this Agent." % rest[1]))
        if not row or row["delete_pending"]:
            refused = v24.failed_server_request(plane, rest[1])
            raise ControlPlaneError(v24.cli_error("Remote Service '%s' was not found.%s" % (
                rest[1], "\nA request of the Server for it failed here: %s" % refused if refused else "")))
        endpoint = _agent_connection_display(plane, row)
        runtime_level = _agent_runtime_level(plane)
        management_verified = (
            _agent_authenticated_management(plane, runtime_level, read)
            if row['enabled'] and str(row['status']).upper() == 'HEALTHY'
            else None
        )
        effective_status = _agent_service_status(
            plane, row, runtime_level, management_verified
        )
        sys.stdout.write(
            "Remote Service: %s\nDestination: %s\nService: %s\nHostname: %s\nStatus: %s\nEndpoint: %s\nEnabled: %s\n"
            % (
                row["name"],
                row["destination"],
                row["service_object"],
                (row["public_hostname"] if "public_hostname" in row.keys() else None) or "-",
                effective_status,
                endpoint,
                "YES" if row["enabled"] else "NO",
            )
        )
        if endpoint.startswith("ssh "):
            sys.stdout.write(_SSH_NOTE)
        refused = v24.failed_server_request(plane, row["name"])
        if refused:
            sys.stdout.write("Last failed request of the Server: %s\n" % refused)
        if row['enabled'] and effective_status == 'HEALTHY':
            sys.stdout.write(
                "Verification: Current Agent connection verified. "
                "Target application availability is not established by this status; "
                "test the public endpoint.\n"
            )
        from drlink_agent_lifecycle import load_lifecycle_intent
        if row['enabled'] and load_lifecycle_intent(plane.root) == 'paused':
            sys.stdout.write('Reason: Agent runtime is intentionally paused.\n')
        elif row['enabled'] and management_verified is False:
            sys.stdout.write(
                "Reason: The Server management identity or authenticated catalog "
                "could not be verified. Link Control connection success alone does not "
                "prove a published Remote Service.\n"
                "Next action:\n"
                "  system diagnostics\n"
                "  On the Server, verify that this Agent is enrolled: show managed-hosts\n"
                "Then verify:\n"
                "  show remote-service %s\n" % row['name']
            )
        elif row["reason"]:
            sys.stdout.write("Reason: %s\n" % row["reason"])
            reason = str(row["reason"]).strip().lower()
            if "authoritative destination reference" in reason or "authoritative_target_mismatch" in reason:
                sys.stdout.write(
                    "Next action:\n"
                    "  On Server: define a Network Object for the actual LAN target.\n"
                    "  On Agent: set remote-service %s destination <NETWORK-OBJECT> service %s enabled\n"
                    "Then verify:\n"
                    "  show remote-service %s\n"
                    "  Test the public endpoint from another machine.\n"
                    % (row["name"], row["service_object"], row["name"])
                )
            elif (
                "synchron" in reason
                or ("pending" in reason and ("runtime" in reason or "activation" in reason))
            ):
                sys.stdout.write(
                    "Next action:\n"
                    "  system synchronize\n"
                    "Then verify:\n"
                    "  show remote-service %s\n"
                    "  show status\n" % row["name"]
                )
        elif (
            row["enabled"]
            and effective_status == "DEGRADED"
            and str(row["status"] or "").strip().upper() == "HEALTHY"
        ):
            # The stored status is not sufficient evidence of a currently
            # verified generation. Explain this read-only, fail-closed
            # projection rather than leaving DEGRADED without a reason.
            sys.stdout.write(
                "Reason: Current Agent runtime verification could not confirm this service.\n"
                "Next action:\n"
                "  system diagnostics\n"
                "  system synchronize\n"
                "Then verify:\n"
                "  show remote-service %s\n"
                "  show status\n" % row["name"]
            )
        import drlink_service_diagnosis as diag

        sys.stdout.write(
            diag.render_diagnosis(
                diag.remote_service_stages(
                    row,
                    runtime_level=runtime_level,
                    management_verified=management_verified,
                    effective_status=effective_status,
                    paused=load_lifecycle_intent(plane.root) == 'paused',
                )
            )
        )
        return 0
    return None


def _show_policy(plane: ControlPlane, family: str, rest: list[str]) -> int:
    pol = v24.get_access_policy(plane, family)
    title = "Remote Access" if family == "remote" else "Internet Access"
    if len(rest) > 2:
        raise ControlPlaneError(v24.cli_error(
            "Unexpected arguments after the Rule name: %s" % " ".join(rest[2:]),
            expected="  show %s-access [<RULE>]" % family))
    if len(rest) == 1:
        sys.stdout.write("%s\n%s\n\n" % (title, "=" * len(title)))
        if pol["mode"] is None:
            state = str(pol["enforcement"]).lower()
            sys.stdout.write("Mode        : No Policy\n%sUnmatched   : %s\n" % (
                "Access      : ON\nEnforcement : -\n" if state == "enabled" else v24.access_state_lines(state),
                {"enabled": "DENY", "bypassed": "ALLOW ALL"}.get(state, "DENY ALL")))
            if family == "remote" and state == "enabled":
                sys.stdout.write("\nNobody can connect to a Remote Service yet. Allow sources: "
                                 "sudo drlink set remote-access <RULE>\n")
        else:
            # unmatched / default action when no rule matches
            eff = v24.effective_policy_result(pol["mode"], pol["enforcement"], False, plane=family)
            if str(pol["enforcement"]).lower() != "enabled":
                eff = "ALLOW ALL" if eff == "ALLOW" else "DENY ALL"
            elif pol["mode"] == "whitelist":
                # With zero rules, whitelist is DENY ALL
                count = v24._count_blocking_rules(plane, family)
                if int(count or 0) == 0:
                    eff = "DENY ALL"
            elif pol["mode"] == "blacklist" and family == "remote":
                count = v24._count_blocking_rules(plane, family)
                if int(count or 0) == 0:
                    eff = "ALLOW ALL"
            sys.stdout.write("Mode        : %s\n%sUnmatched   : %s\n" % (
                pol["mode"].upper(), v24.access_state_lines(pol["enforcement"]), eff))
        if family == "internet":
            import json
            from pathlib import Path
            from frp_egress_control import listen_bind
            endpoint_configured = False
            try:
                cfg = json.loads((Path(plane.root or '/') / 'etc/drlink/config.json').read_text())
                bind_host, proxy_port = listen_bind(cfg)
                proxy_host = (_scfg.resolve_public_endpoint_host(cfg, root=plane.root)
                              if bind_host in ('0.0.0.0', '::', '*') and _scfg else bind_host)
                if proxy_host:
                    endpoint_configured = True
                    if ':' in proxy_host and not proxy_host.startswith('['):
                        proxy_host = '[%s]' % proxy_host
                    sys.stdout.write('Proxy endpoint: http://%s:%s\n' % (proxy_host, proxy_port))
                else:
                    sys.stdout.write('Proxy endpoint: public Server address unavailable\n')
            except (OSError, ValueError):
                sys.stdout.write('Proxy endpoint: unavailable (check Server configuration)\n')
            readiness, recovery = v24.restricted_policy_readiness(
                family, pol["mode"], pol["enforcement"]
            )
            sys.stdout.write("Policy readiness : %s\n" % readiness)
            sys.stdout.write("Runtime readiness: %s\n" % (
                "NOT TESTED (endpoint configured; connectivity not verified)" if endpoint_configured
                else "UNAVAILABLE (no usable proxy endpoint)"))
            if not endpoint_configured:
                sys.stdout.write("Run: sudo drlink system diagnostics\n")
            if recovery:
                sys.stdout.write("Recovery    : %s\n" % recovery)
            import drlink_service_diagnosis as diag
            sys.stdout.write(diag.render_diagnosis(diag.internet_access_stages(
                mode=pol["mode"], enforcement=pol["enforcement"],
                enabled_rules=sum(rx.rule_in_effect(row) for row in plane.conn.execute(
                    "SELECT enabled, expires_at, expiry_lapsed_for FROM policy_rules WHERE plane = ?", (family,))),
                proxy_error="" if endpoint_configured else "check the Server configuration")))
        sys.stdout.write("\nRules:\n")
        rows = list(
            plane.conn.execute(
                "SELECT name, enabled, expires_at, expiry_lapsed_for FROM policy_rules WHERE plane = ? ORDER BY name", (family,)
            )
        )
        if not rows:
            sys.stdout.write("  No rules configured.\n")
        else:
            for row in rows:
                sys.stdout.write(
                    "  %s (%s)\n"
                    % (row["name"], rx.row_status(row))
                )
        return 0
    rule = plane._get_rule(family, rest[1])
    if not rule:
        raise ControlPlaneError(v24.cli_error("Rule '%s' was not found." % rest[1]))
    view = plane._rule_view(rule)
    service_selector = v24._rule_service_public_name(plane, rule["id"])
    sys.stdout.write(
        "%s Rule: %s\nSource: %s\nDestination: %s\nService: %s\nService details: %s\nEnabled: %s\n"
        % (
            title,
            view["name"],
            ", ".join(view.get("sources") or []) or "-",
            ", ".join(view.get("destinations") or []) or "-",
            service_selector or "No named selector",
            ", ".join(view.get("services") or []) or "-",
            "YES" if view["enabled"] else "NO",
        )
    )
    for line in rx.detail_lines(rule["expires_at"] if "expires_at" in rule.keys() else None):
        sys.stdout.write(line + "\n")
    return 0


def _show_ai_policy(plane: ControlPlane, rest: list[str]) -> int:
    pol = v24.get_access_policy(plane, "ai")
    if len(rest) == 1:
        sys.stdout.write("AI Access\n=========\n\n")
        if pol["mode"] is None:
            sys.stdout.write("Mode        : No Policy\nEnforcement : -\nUnmatched   : DENY\n")
        else:
            eff = v24.effective_policy_result(
                pol["mode"], pol["enforcement"], False, plane="ai"
            )
            if str(pol["enforcement"]).lower() == "disabled":
                eff = "DENY ALL"
            count = v24._count_blocking_rules(plane, "ai")
            if pol["mode"] == "whitelist" and int(count or 0) == 0 and str(pol["enforcement"]).lower() != "disabled":
                eff = "DENY ALL"
            sys.stdout.write("Mode        : %s\n%sUnmatched   : %s\n" % (
                pol["mode"].upper(), v24.access_state_lines(pol["enforcement"]), eff))
        readiness, recovery = v24.restricted_policy_readiness(
            "ai", pol["mode"], pol["enforcement"]
        )
        sys.stdout.write("Readiness   : %s\n" % readiness)
        if recovery:
            sys.stdout.write("Recovery    : %s\n" % recovery)
        sys.stdout.write("\nRules:\n")
        rows = list(plane.conn.execute("SELECT name, enabled, expires_at, expiry_lapsed_for, job_timeout_seconds FROM ai_policy_rules ORDER BY name"))
        if not rows:
            sys.stdout.write("  No rules configured.\n")
        else:
            for row in rows:
                cap_label = " inherits job cap" if row["job_timeout_seconds"] is None else " job cap=%ss" % row["job_timeout_seconds"]
                sys.stdout.write("  %s (%s)%s\n" %
                                 (row["name"], rx.row_status(row), cap_label))
        archived = plane.conn.execute("SELECT COUNT(*) FROM ai_access_rules").fetchone()[0]
        if archived:
            sys.stdout.write("Retained pre-v2.4 records: %s (not effective AI Access rules; review before recreating in current policy).\n" % archived)
        import drlink_service_diagnosis as diag

        sys.stdout.write(
            diag.render_diagnosis(
                diag.ai_access_stages(
                    mode=pol["mode"],
                    enforcement=pol["enforcement"],
                    enabled_rules=diag.enabled_rule_count(plane, "ai_policy_rules"),
                    executor_readiness=diag.collect_executor_readiness(plane),
                )
            )
        )
        return 0
    row = plane.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
    ).fetchone()
    if not row:
        raise ControlPlaneError(v24.cli_error("Rule '%s' was not found." % rest[1]))
    principal = plane.conn.execute(
        "SELECT name FROM ai_principals WHERE id = ?", (row["source_identity_id"],)
    ).fetchone()
    dest_label, perm_label = _ai_rule_labels(plane, row)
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
        "Async Job cap: %s" % ("inherit" if row["job_timeout_seconds"] is None else "%s seconds" % row["job_timeout_seconds"]),
    ]
    lines.extend(rx.row_detail_lines(row, pad=True))
    binding = v24.ai_rule_execution(row)
    if binding:
        if binding=={"mode":"host-default"}:
            lines.append("Execution   : host-default (approved nonadministrative account)")
        else:
            lines.append("Accounts    : %s" % ", ".join(binding["accounts"]))
            lines.append("Default account: %s" % binding["default"])
        lines.append("Execution eligibility: target-local approval required")
    if pol.get("mode"):
        lines.append("Mode        : %s" % str(pol["mode"]).upper())
        lines.append("Enforcement : %s" % str(pol.get("enforcement") or "-").upper())
    from drlink_ai_readiness import show_rule_readiness
    sys.stdout.write("\n".join(lines) + "\n" + show_rule_readiness(plane, row))
    return 0


def _ai_rule_labels(plane, row) -> tuple[str, str]:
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
    elif row["destination_ref_kind"] == "server" and row["destination_ref_id"] == v24.SERVER_SELF_REF_ID:
        dest_label = v24.SERVER_SELF_TARGET
    elif row["destination_ref_kind"] == v24.TRUSTED_MANAGED_HOSTS_KIND and row["destination_ref_id"] == v24.TRUSTED_MANAGED_HOSTS_REF_ID:
        dest_label = v24.TRUSTED_MANAGED_HOSTS_TARGET
    elif row["destination_ref_kind"] == v24.MANAGED_HOST_GROUP_KIND:
        gid = row["destination_ref_id"]
        label = v24.list_ai_managed_host_groups(plane).get(gid, "missing / unavailable")
        dest_label = "%s%s (%s)" % (v24.MANAGED_HOST_GROUP_PREFIX, gid, label)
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
    return dest_label, perm_label


def _show_identity_access(plane, principal) -> None:
    """Describe configured grants and policy-matched hosts; never claim OS access."""
    policy = v24.get_access_policy(plane, "ai")
    identity_verified = bool(principal["enabled"]) and str(principal["credential_status"] or "").lower() in ("verified", "active")
    rows = list(plane.conn.execute(
        "SELECT * FROM ai_policy_rules WHERE source_identity_id=? ORDER BY name COLLATE NOCASE",
        (principal["id"],),
    ))
    hosts = [r["name"] for r in plane.conn.execute(
        "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id=o.id "
        "JOIN clients c ON c.id=e.client_id WHERE o.type='managed_endpoint' AND o.origin='managed' "
        "AND o.status='active' AND c.trust_status='trusted' "
        "AND lower(c.status) NOT IN ('retired','removed','deleted') ORDER BY o.name COLLATE NOCASE"
    )]
    sys.stdout.write("\nAI Access Rules: %s\nPolicy enforcement: %s\n" % (
        len(rows), str(policy.get("enforcement") or "-").upper()))
    authorized = set()
    for row in rows:
        destination, permission = _ai_rule_labels(plane, row)
        paths = v24.list_ai_policy_path_scopes(plane, row["name"])
        capabilities = v24._ai_rule_permissions(plane, row)
        active = (identity_verified and rx.rule_in_effect(row) and bool(capabilities)
                  and v24.effective_policy_result(policy["mode"], policy["enforcement"], True, plane="ai") == "ALLOW")
        matched_hosts = []
        if active and (capabilities - v24.FILE_PERMISSIONS or paths):
            matched_hosts = [host for host in hosts if v24._ref_name_match(
                plane, row["destination_ref_kind"], row["destination_ref_id"], host)]
            authorized.update(matched_hosts)
        sys.stdout.write("  Rule: %s (%s)\n" % (row["name"], rx.row_status(row)))
        sys.stdout.write("    Destination: %s\n    Permission: %s\n    Capabilities: %s\n    Paths: %s\n" % (
            destination, permission, ", ".join(sorted(capabilities)) or "-", ", ".join(paths) or "-"))
        sys.stdout.write("    Policy-matched current trusted Managed Hosts: %s\n" % (", ".join(matched_hosts) or "none"))
        if row["destination_ref_kind"] == "server":
            sys.stdout.write("    Server-self rule: %s (separate runtime controls apply)\n" % ("enabled by policy" if active else "not enabled by policy"))
        if not active:
            sys.stdout.write("    Effective policy: DENY (inactive Identity, Rule, permission or enforcement, or an expired Rule)\n")
        from drlink_ai_readiness import show_rule_readiness
        sys.stdout.write("".join("    %s\n" % line if line else "" for line in show_rule_readiness(plane, row).strip("\n").split("\n")))
    sys.stdout.write("Policy-matched current trusted Managed Hosts: %d\n" % len(authorized))
    sys.stdout.write("Unmatched access: DENY. File operations require matching canonical paths; OS permissions and host connectivity still apply.\n")
    if not rows:
        sys.stdout.write("No AI Access Rules configured for this Identity.\n")


def _show_ai_log(plane: ControlPlane, args: list[str]) -> int:
    identity = destination = permission = None
    i = 0
    while i < len(args):
        key = args[i].lower()
        if key not in ("identity", "destination", "permission"):
            raise ControlPlaneError(v24.cli_error(
                "Unknown AI Access Log filter '%s'." % args[i],
                expected=("  show ai-access-log [identity <IDENTITY>] "
                          "[destination <DESTINATION>] [permission <PERMISSION>]"),
            ))
        if {"identity": identity, "destination": destination, "permission": permission}[key] is not None:
            raise ControlPlaneError(v24.cli_error(
                "AI Access Log filter '%s' was given more than once." % key,
                expected=("  show ai-access-log [identity <IDENTITY>] "
                          "[destination <DESTINATION>] [permission <PERMISSION>]"),
            ))
        if key in ("identity", "destination", "permission") and i + 1 >= len(args):
            raise ControlPlaneError(v24.cli_error(
                "AI Access Log filter '%s' requires a value." % key,
                expected=("  show ai-access-log [identity <IDENTITY>] "
                          "[destination <DESTINATION>] [permission <PERMISSION>]"),
            ))
        if key in ("identity", "destination", "permission"):
            if key == "identity":
                identity = args[i + 1]
            elif key == "destination":
                destination = args[i + 1]
            else:
                permission = args[i + 1]
            i += 2
            continue
    rows = plane.list_ai_activity(principal=identity, endpoint=destination,
                                  capabilities=v24.capabilities_of(permission) if permission else None)
    visible_rows = [(row, row.get("capability") or row.get("action") or "-") for row in rows]
    if not visible_rows:
        unknown = plane.unknown_ai_activity_name(principal=identity, endpoint=destination)
        sys.stdout.write((unknown or "No AI Access Log entries found.") + "\n")
        return 0
    sys.stdout.write("%-22s %-10s %-14s %-12s %-10s %-11s %s\n" %
                     ("TIME", "IDENTITY", "DESTINATION", "PERMISSION", "RESULT", "EXECUTION", "EXIT CODE"))
    for row, cap in visible_rows:
        sys.stdout.write(
            "%-22s %-10s %-14s %-12s %-10s %-11s %s\n"
            % (
                row.get("timestamp") or "-",
                row.get("principal") or row.get("principal_name") or "-",
                row.get("endpoint_name") or row.get("endpoint") or "-",
                v24.CAP_TO_PERMISSION.get(str(cap), str(cap)),
                row.get("result") or row.get("decision") or "-",
                row.get("execution_state") or "-",
                row.get("exit_code") if row.get("exit_code") is not None else "-",
            )
        )
    if len(rows) >= plane.AI_ACTIVITY_LIMIT:
        sys.stdout.write("Only the latest %d entries are shown. Narrow the list with identity, destination or permission.\n"
                         % plane.AI_ACTIVITY_LIMIT)
    return 0


def _confirmed(question: str) -> bool:
    """Ask before a change. Without an answer nothing is changed, and that is said."""
    from drlink_control_cli import _confirm_from_stdin, _stdin_is_interactive
    from drlink_v24_bundle import _confirm_requested
    if _confirm_requested(False):
        return True
    if not _stdin_is_interactive():
        sys.stderr.write("ERROR: This command requires confirmation.\n"
                         "Run interactively and answer y, or add --yes.\nNo changes were applied.\n")
        return False
    if _confirm_from_stdin(question):
        return True
    from drlink_control_cli import _cancelled

    _cancelled()
    return False


def _require_owner(plane, res) -> None:
    if res == "remote-service":
        _require_agent(plane)
    else:
        _require_server(plane, v24.NAME_TABLES[res][0] + "s")


def _require_wizard(command: str, usage: str = "") -> None:
    if not _guided_create_available():
        raise ControlPlaneError("ERROR:\n%s is guided and needs an interactive terminal.%s\n\nNo changes were applied." % (
            command, "\nWithout one: %s" % usage if usage else ""))


def _sync_web(plane, changed=None):
    """The change is committed; report what serving it still needs. True: it is not in effect, or that is not known.

    ``changed`` is the ID of the service that was changed. What keeps another one from being served is shown as
    well, but it is no failure of this change.
    """
    if plane.root and str(plane.root) != "/":
        return False
    import drlink_web_manager
    try:
        problems = drlink_web_manager.sync()["problems"]
    except (OSError, ValueError, drlink_web_manager.WebManagerError) as exc:
        sys.stdout.write("Attention: the change is stored, but web publishing could not confirm it: %s\n"
                         "Do not repeat the change. Web publishing applies it by itself; see: show system-health\n" % exc)
        return True
    for problem in sorted({str(p) for p in problems.values()}):
        sys.stdout.write("Attention: %s\n" % problem)
    failed = bool(problems) if changed is None else changed in problems
    if failed:
        sys.stdout.write("The change is stored and is not in effect yet. Do not repeat it; it follows when the cause is removed.\n")
    return failed


def _agent_web_running(plane):
    """Runtime names this Agent's web connection carries now."""
    if plane.root and str(plane.root) != "/":
        return {}
    try:
        import drlink_web_agent
        return drlink_web_agent.Connection().running()
    except (OSError, ValueError):
        return {}


def _connect_pending_web(plane, record):
    """Open the connection for a name changed here now, not at the Agent's next round."""
    if plane.root and str(plane.root) != "/":
        return
    from drlink_mgmt_sync import MgmtSyncError
    from drlink_v24_runtime import remote_service_proxy_id
    import drlink_web_agent
    try:
        drlink_web_agent.publish_now(remote_service_proxy_id(record["name"]) if record["desired_enabled"] else None)
    except (OSError, ValueError, MgmtSyncError, drlink_web_agent.WebConnectionError) as exc:
        sys.stdout.write("Attention: the change is stored; its connection follows within a minute: %s\n" % exc)


def _print_pending_web(record,*,observed=None,edit="set remote-service"):
    import drlink_web_check
    from drlink_v24_runtime import remote_service_proxy_id
    suffix = remote_service_proxy_id(record["name"])
    ready = bool(record["desired_enabled"]) and any(
        up and name.endswith(suffix) for name, up in (observed or {}).items())
    outside, dns = record.get("external") or {}, record.get("dns") or {}
    verified = ready and outside.get("state") == drlink_web_check.VERIFIED and not dns
    status = ("INGRESS_READY (visitors reach the name; target health not verified)" if verified else
              "UNVERIFIED (connected for this hostname; not confirmed from outside yet)" if ready else
              "DISABLED" if not record["desired_enabled"] else
              "PENDING_INGRESS (reserved; the Server shows why it is not published)")
    sys.stdout.write("Remote Service: %s\nHostname: %s%s\nStatus: %s\n"
                     "Publication: FQDN\nPublic Scheme: %s\nTLS Mode: %s\nDesired State: %s\n"
                     % (record["name"],record["public_hostname"],
                        " (automatic)" if record.get("hostname_intent") == "auto" else "",status,record["public_scheme"],
                        record["tls_mode"] or "-", "Enabled" if record["desired_enabled"] else "Disabled"))
    from frp_hostname import WEB_ORIGIN_CLI_FIELDS
    for key,label in WEB_ORIGIN_CLI_FIELDS.items():
        if record.get(key):
            sys.stdout.write("%s: %s\n" % (label,record[key]))
    sys.stdout.write("%s: %s (%s)\n" %
                     ("Endpoint" if verified else "Proposed endpoint",
                      _fqdn_connection_display(record["public_hostname"], record),
                      "Remote Access policy applies" if verified else "not verified from outside yet"))
    if record["desired_enabled"]:
        if dns:
            sys.stdout.write("DNS: %s\n" % dns.get("detail"))
        else:
            sys.stdout.write("From outside: %s\n" % drlink_web_check.describe(outside))
        if (dns or outside).get("advice"):
            sys.stdout.write("To do: %s\n" % (dns or outside)["advice"])
    if record.get("previous_hostname"):
        sys.stdout.write("Replaces: %s keeps working until the new hostname is verified; then it is withdrawn. "
                         "To keep it: %s %s hostname %s\n" % (record["previous_hostname"], edit, record["name"],
                                                             record["previous_hostname"]))
    elif "generation" in record and record.get("hostname_intent"):
        sys.stdout.write("Change the name: %s %s hostname <NAME|FQDN|auto>\n" % (edit, record["name"]))


# Where the names of each resource are kept. Names are unique without regard to
# letter case.
def handle_set(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    if _legacy_backend_resource(res):
        return None
    if len(rest) > 1:
        v24.refuse_name_in_other_case(plane, res, rest[1])
    if len(rest) == 1 and res in v24.NAME_TABLES and _guided_create_available():
        _require_owner(plane, res)
        from drlink_v24_wizard import run_wizard
        return run_wizard(plane, res, None)
    if res == "enrollment" and rest[1:] == ["zero-touch"]:
        _require_server(plane, "Enrollments")
        from drlink_server_setup import run_enrollment_wizard
        return run_enrollment_wizard(plane)
    if res == "server" and len(rest) == 1:
        _require_server(plane, "Server settings")
        _require_wizard("set server", "set server public-hostname <FQDN> | bootstrap-hostname <FQDN> | publication-domain <DOMAIN> | "
                        "web-publishing <enabled|disabled>")
        from drlink_server_setup import run_server_settings_wizard
        return run_server_settings_wizard(plane)
    if res == "managed-host":
        _require_server(plane, "Managed Hosts")
        if len(rest) < 3:
            _require_wizard("set managed-host", "set managed-host <HOST> group <GROUP> | remote-service <NAME>")
            from drlink_server_setup import run_managed_host_wizard
            return run_managed_host_wizard(plane, rest[1] if len(rest) == 2 else None)
        if rest[2] != "remote-service":
            raise ControlPlaneError("Usage: set managed-host <HOST> group <GROUP> | remote-service <NAME>")
        if len(rest) < 4:
            raise ControlPlaneError("Usage: set managed-host <HOST> remote-service <NAME>")
        host, name = rest[1], rest[3]
        host_selector = plane.host_selector(plane.require_client(host)["id"])
        if len(rest) > 4 and rest[4] == "move":
            from frp_hostname import WEB_ORIGIN_CLI_FIELDS
            owner = plane.require_client(host)["id"]
            fields = v24.parse_kv_tokens(rest[4:], allowed={"move", "publication", "hostname", "origin-host", "origin-tls-name", "origin-trust"},
                resource="Move to hostname", allowed_hint="move start|finish|cancel [hostname FQDN|auto] [origin-host ... origin-tls-name ... origin-trust ...]")
            operation = fields.pop("move", None)
            publication = fields.pop("publication", "fqdn")
            if publication not in ("fqdn", "port") or operation not in ("start", "finish", "cancel") or operation != "start" and fields:
                raise ControlPlaneError("Usage: set managed-host <HOST> remote-service <NAME> move start [hostname <FQDN|auto>] | finish | cancel")
            if operation == "start":
                if publication == "port":
                    result = web_publication.start_move_to_port(plane, owner, name)
                    text = "%s keeps working at %s. The Agent is opening Port %s.\n" % (
                        result["name"], result["hostname"], result.get("port") or "(pending)")
                    text += "Check show managed-host %s remote-services moves, then finish or cancel.\n" % host_selector
                else:
                    result = web_publication.start_move(plane, owner, name, hostname=fields.get("hostname", "auto"),
                        origin={key: fields[cli] for key, cli in WEB_ORIGIN_CLI_FIELDS.items() if cli in fields})
                    text = "%s is now also published as https://%s. Port %s keeps working.\n" % (
                        result["name"], result["hostname"], result["port"])
                if publication == "fqdn":
                    if result["dns"]["state"] != "NOT_CHECKED":
                        text += "DNS: %s\n" % result["dns"]["detail"]
                    if result["advice"]:
                        text += "To do: %s\n" % result["advice"]
                    text += "Finish or cancel the move later. It can be finished once the hostname is verified from outside.\n"
            elif operation == "cancel":
                reviewed = web_publication.move_state(plane, owner, name)
                if reviewed is None:
                    raise ControlPlaneError("Remote Service %s is not being moved" % name)
                question = ("Close Port %s again? The hostname stays. [y/N]:" % reviewed["port"]
                            if reviewed["to"] == "port" else
                            "Withdraw the hostname of %s and end its connections? The Port stays. [y/N]:" % name)
                if not _confirmed(question):
                    return 1
                result = web_publication.cancel_move(plane, owner, name, reviewed=reviewed)
                if reviewed["to"] == "port":
                    text = "%s keeps %s. %s\n" % (result["name"], result["hostname"], (
                        "Port %s is released as soon as the Agent has removed it." % result["port"]
                        if result["state"] == "FINISHING" else "No Port was opened."))
                else:
                    text = "%s is published on Port %s only.\n" % (result["name"], result["port"])
            else:
                reviewed = web_publication.move_state(plane, owner, name)
                if reviewed is None:
                    raise ControlPlaneError("Remote Service %s is not being moved" % name)
                question = ("Withdraw the hostname of %s and end its connections? Port %s stays. [y/N]:" %
                            (name, reviewed["port"]) if reviewed["to"] == "port" else
                            "Release the Port of %s and keep only the hostname? [y/N]:" % name)
                if not _confirmed(question):
                    return 1
                result = web_publication.finish_move(plane, owner, name, reviewed=reviewed)
                if reviewed["to"] == "port":
                    text = "%s keeps Port %s. Its hostname is withdrawn.\n" % (result["name"], result["port"])
                else:
                    text = "%s keeps https://%s. Port %s is released as soon as the Agent has removed it.\n" % (
                        result["name"], result["hostname"], result["port"])
            sys.stdout.write(text)
            return 1 if _sync_web(plane, result["id"]) else 0
        pending = v24.pending_web_managed_record(plane,plane.require_client(host)["id"],name)
        if len(rest) == 4:
            from drlink_v24_wizard import run_managed_remote_service_wizard
            return run_managed_remote_service_wizard(plane, host, name)
        kv = v24.parse_kv_tokens(
            rest[4:], allowed={"destination", "service", "enabled", "hostname","publication","application","public-scheme","tls","origin-host","origin-tls-name","origin-trust"},
            resource="Remote Service", allowed_hint="service, destination, publication fqdn|port, hostname, application, public-scheme, tls, origin-host, origin-tls-name, origin-trust, enabled|disabled")
        if kv.get("publication","port") not in ("port","fqdn"):
            raise ControlPlaneError("Publication must be fqdn or port")
        if (not pending and v24.fqdn_first_fields_eligible(kv)
                and v24.managed_new_web_fqdn_first(plane,plane.require_client(host)["id"],name,kv.get("service"),kv)):
            kv["publication"] = "fqdn"
            sys.stdout.write("Publication: FQDN (default for a new Web service; use publication port for legacy Port)\n")
        if pending or kv.get("publication") == "fqdn":
            result = v24.change_pending_web_managed(plane,host,name,kv)
            stored = v24.pending_web_managed_record(plane,plane.require_client(host)["id"],result["name"]) or {}
            unserved = _sync_web(plane, stored.get("id")) and bool(stored.get("desired_enabled", True))
            _print_pending_web(result,edit="set managed-host %s remote-service" % host_selector)
            return 1 if unserved else 0
        if set(kv) & {"application","public-scheme","tls","origin-host","origin-tls-name","origin-trust"} or kv.get("hostname") == "auto":
            raise ControlPlaneError("Web publication fields require explicit publication fqdn")
        enabled = None if "enabled" not in kv else kv["enabled"] == "yes"
        hostname_arg = None
        if "hostname" in kv:
            hostname_arg = "" if kv["hostname"].casefold() == "none" else kv["hostname"]
        notice = v24.remote_service_retarget_notice(
            plane, name, destination=kv.get("destination"), service=kv.get("service"),
            client_id=plane.require_client(host)["id"])
        reviewed = v24._managed_remote_service_definition(plane, plane.require_client(host)["id"], name)
        if notice and not _confirmed(notice + "\nChange it? [y/N]:"):
            return 1
        result = v24.queue_managed_remote_service(
            plane, host, name, destination=kv.get("destination"), service=kv.get("service"), enabled=enabled,
            expected_definition=reviewed,
            **({"public_hostname": hostname_arg} if "hostname" in kv else {}))
        sys.stdout.write("Remote Service request: %s (PENDING Agent application)\n"
                         "Inspect: show managed-host %s remote-services\n" % (result["id"], host_selector))
        return 0
    # The state of a whole plane: stopped, on, or (Remote Access) on without its Rules.
    if res in ("remote-access", "internet-access", "ai-access") and (
            len(rest) == 2 and rest[1] in ("enabled", "disabled") or len(rest) >= 2 and rest[1] == "enforcement"):
        _require_server(plane, _policy_resource_label(res))
        from drlink_control_cli import _run

        title = _title(res)
        state = rest[1]
        if state == "enforcement":
            if res != "remote-access":
                raise ControlPlaneError(
                    "Only Remote Access can bypass its Rules. To stop %s, run: set %s disabled\n\n"
                    "No changes were applied." % (title, res))
            state = {"bypass": "bypassed", "enforce": "enabled"}.get(rest[2] if len(rest) == 3 else "")
            if state is None:
                raise ControlPlaneError("Usage: set remote-access enforcement bypass|enforce")
            if state == "enabled" and v24.get_access_policy(plane, res)["enforcement"] == "disabled":
                raise ControlPlaneError(
                    "Remote Access is stopped. To start it with its Rules, run: set remote-access enabled\n\n"
                    "No changes were applied.")
        result = _run(v24.set_policy_enforcement, plane, res, state)
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        pol = v24.get_access_policy(plane, res)
        sys.stdout.write("%s\n%s\n\nMode        : %s\n%s\nSaved rules remain unchanged.\n" % (
            title, "=" * len(title), (pol["mode"] or "No Policy").upper(), v24.access_state_lines(state)))
        return policy_change_result(plane, [res], "The access state was changed")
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
        if result.get("operation") == "no_change":
            sys.stdout.write("NO CHANGE: Network Object %s already has the requested value.\n" % name)
        else:
            sys.stdout.write("Network Object %s: %s\n" % ({"create":"created","update":"updated"}.get(result["operation"],result["operation"]), name))
        refs = plane.object_references(name)
        return _verify_referenced_selector_runtime(plane, refs, "Network Object %s was changed" % name)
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
        return _verify_referenced_selector_runtime(plane, v24.network_group_references(plane, name), "Network Group %s was changed" % name)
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
            allowed={"type", "port", "application"},
            resource="Service Object",
            allowed_hint="type, port, application",
        )
        port = v24.validate_service_object_port(kv["port"]) if "port" in kv else None
        from drlink_control_cli import _run

        result = _run(
            v24.set_service_object,
            plane,
            name,
            type=kv.get("type"),
            port=port,
            application=kv.get("application"),
            oneshot=True,
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("Service Object set: %s\n" % name)
        return _verify_referenced_selector_runtime(plane, v24.service_object_references(plane, name), "Service Object %s was changed" % name)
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
        refs = []
        for row in plane.conn.execute("SELECT r.plane FROM rule_service_refs x JOIN policy_rules r ON r.id=x.rule_id WHERE x.ref_kind='service_group' AND x.ref_id=(SELECT id FROM service_groups WHERE name=? COLLATE NOCASE)", (name,)):
            refs.append({"kind": "policy", "plane": row["plane"]})
        return _verify_referenced_selector_runtime(plane, refs, "Service Group %s was changed" % name)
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
    if res in ("remote-access", "internet-access"):
        _require_server(plane, _policy_resource_label(res))
        if len(rest) < 2:
            raise ControlPlaneError("Usage: set %s <RULE> ..." % res)
        name = rest[1]
        extra = rest[2:]
        if not extra:
            if not _guided_create_available():
                raise ControlPlaneError(
                    "ERROR: Guided %s setup requires an interactive terminal.\n"
                    "Use: set %s <RULE> mode <MODE> source <SOURCE> destination <DESTINATION> service <SERVICE> enabled|disabled\n"
                    "No changes were applied." % (res, res)
                )
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, res, name)
        title = "Remote Access" if res == "remote-access" else "Internet Access"
        kv = v24.parse_kv_tokens(
            extra,
            allowed={"mode", "source", "destination", "service", "enabled", "expires"},
            resource=title,
            allowed_hint="source, destination, service, mode, enabled|disabled, expires",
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
            expires=kv.get("expires"),
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        return _access_rule_activation_result(plane, res, name)
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        if len(rest) < 2:
            from drlink_v24_wizard import run_wizard
            return run_wizard(plane, "ai-access", None)
        name = rest[1]
        extra = rest[2:]
        if not extra:
            from drlink_v24_wizard import run_wizard

            return run_wizard(plane, "ai-access", name)
        kv = v24.parse_kv_tokens(
            extra,
            allowed={"source", "destination", "permission", "paths", "accounts", "default-account", "execution", "job-timeout", "enabled", "expires"},
            resource="AI Access",
            allowed_hint="source, destination, permission, paths, execution host-default, accounts, default-account, job-timeout <seconds|inherit>, enabled|disabled, expires",
        )
        enabled = None
        if "enabled" in kv:
            enabled = str(kv["enabled"]).lower() in ("yes", "true", "1", "enabled")
        from drlink_control_cli import _run

        paths = None
        if "paths" in kv:
            paths = v24._normalize_path_scope_patterns(v24.parse_ai_paths_field(kv.get("paths")))
        execution = None
        if "execution" in kv:
            if kv["execution"]!="host-default" or "accounts" in kv or "default-account" in kv:
                raise ControlPlaneError("Use execution host-default OR accounts and default-account. No changes were applied.")
            execution={"mode":"host-default"}
        elif "accounts" in kv or "default-account" in kv:
            if "accounts" not in kv or "default-account" not in kv:
                raise ControlPlaneError("Supply accounts and default-account together. No changes were applied.")
            execution = v24.normalize_ai_execution_binding({
                "default": kv["default-account"],
                "accounts": kv["accounts"].split(","),
            })
        job_timeout_seconds = None
        if "job-timeout" in kv:
            token = str(kv["job-timeout"]).strip().lower()
            if token not in ("inherit", "none"):
                try:
                    job_timeout_seconds = int(token)
                except ValueError as exc:
                    raise ControlPlaneError("job-timeout must be 1..86400 seconds or inherit.") from exc
                if not 1 <= job_timeout_seconds <= 86400:
                    raise ControlPlaneError("job-timeout must be 1..86400 seconds or inherit.")
        result = _run(
            v24.set_ai_access_rule,
            plane,
            name,
            source=kv.get("source"),
            destination=kv.get("destination"),
            permission=kv.get("permission"),
            paths=paths,
            execution=execution,
            **({"job_timeout_seconds": job_timeout_seconds} if "job-timeout" in kv else {}),
            enabled=enabled,
            oneshot=True,
            expires=kv.get("expires"),
        )
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("AI Access Rule set: %s\n" % name + v24.ai_rule_macos_link_note(plane, name))
        return 0
    if res == "mcp-server":
        _require_server(plane, "MCP Server Settings")
        if len(rest) != 1:
            from drlink_control_cli import _set_mcp_tls
            return _set_mcp_tls(plane, rest[1:])
        from drlink_v24_wizard import run_mcp_server_setup
        return run_mcp_server_setup(plane)
    if res == "ai-identity":
        _require_server(plane, "AI Identities")
        from drlink_v24_wizard import run_wizard
        if len(rest) >= 3:
            from drlink_control_cli import _ai_identity_action
            question = {"rotate": "Replace the credential of %s? The present one stops working at once. [y/N]:",
                        "revoke": "Revoke the credential of %s? Its AI client loses access at once. [y/N]:"}.get(rest[2])
            if question and len(rest) == 3 and plane.get_principal(rest[1]) and not _confirmed(question % rest[1]):
                return 1
            return _ai_identity_action(plane, rest[1], rest[2:])
        return run_wizard(plane, "ai-identity", rest[1] if len(rest) == 2 else None)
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
            allowed={"destination", "service", "enabled", "hostname", "publication", "application", "public-scheme", "tls","origin-host","origin-tls-name","origin-trust"},
            resource="Remote Service",
            allowed_hint="destination, service, publication fqdn|port, application http|https, hostname auto|FQDN|none, public-scheme http|https, tls server|passthrough, origin-host, origin-tls-name, origin-trust, enabled|disabled",
        )
        if kv.get("publication","port") not in ("port","fqdn"):
            raise ControlPlaneError("Publication must be fqdn or port")
        pending = v24.resolve_agent_pending_web_for_edit(plane,name)
        if (not pending and v24.fqdn_first_fields_eligible(kv)
                and v24.agent_new_web_fqdn_first(plane,name,kv.get("service"),fields=kv)):
            kv["publication"] = "fqdn"
            sys.stdout.write("Publication: FQDN (default for a new Web service; use publication port for legacy Port)\n")
        if pending or kv.get("publication") == "fqdn":
            if kv.get("publication","fqdn") != "fqdn":
                raise ControlPlaneError(v24.MOVE_TO_PORT_ON_SERVER % (name, name))
            reviewed=(pending["server_epoch"],pending["id"],pending["generation"]) if pending else None
            result = v24.change_pending_web_agent(plane,name,kv,reviewed=reviewed)
            _connect_pending_web(plane,result)
            _print_pending_web(result,observed=_agent_web_running(plane))
            return 0
        if set(kv) & {"application","public-scheme","tls","origin-host","origin-tls-name","origin-trust"} or kv.get("hostname") == "auto":
            raise ControlPlaneError("Web publication fields require explicit publication fqdn in this development candidate")
        enabled = None
        if "enabled" in kv:
            enabled = str(kv["enabled"]).lower() in ("yes", "true", "1", "enabled")
        notice = v24.remote_service_retarget_notice(
            plane, name, destination=kv.get("destination"), service=kv.get("service"))
        reviewed = v24.agent_service_definition(plane, name)
        if notice and not _confirmed(notice + "\nChange it? [y/N]:"):
            return 1
        address = v24.managed_host_address_notice(plane, kv.get("destination"))
        if address:
            sys.stdout.write(address + "\n")
        _agent_operation_progress("Updating Remote Service; checking Server connectivity and local runtime...")
        with _agent_operation_wait_progress("Updating Remote Service"):
            reachable = v24.detect_server_reachable(plane, plane.root)
            result = v24.set_remote_service_agent(
                plane,
                name,
                destination=kv.get("destination"),
                service=kv.get("service"),
                public_hostname=(
                    "" if str(kv["hostname"]).lower() in ("none", "off", "clear")
                    else kv["hostname"]
                ) if "hostname" in kv else None,
                enabled=enabled,
                oneshot=True,
                root=plane.root,
                server_reachable=reachable,
                expected_definition=reviewed,
            )
        sys.stdout.write(v24.format_remote_service_view(result.get("view") or {"name": name, "destination": "-", "service": "-", "status": "HEALTHY", "endpoint": "-"}))
        return 1 if result.get("activation_failed") else 0
    return None


def handle_unset(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    if _legacy_backend_resource(res):
        return None
    if len(rest) == 1 and res in v24.NAME_TABLES and _guided_create_available():
        _require_owner(plane, res)
        from drlink_v24_wizard import choose_existing
        chosen = choose_existing(plane, res)
        if chosen is None:
            return 0
        rest = [res, chosen]
    if res in ("remote-access", "internet-access", "ai-access") and len(rest) >= 2 and rest[1] == "policy":
        _require_server(plane, _policy_resource_label(res))
        from drlink_control_cli import _run

        if len(rest) != 2:
            raise ControlPlaneError("Usage: unset %s policy" % res)
        if res == "ai-access":
            sys.stdout.write("Reset ALL AI Access Rules; AI Identities and permission objects are retained. To delete a single Rule, use unset ai-access <RULE>.\n")
        result = _run(v24.reset_access_policy, plane, res)
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("%s policy reset.\nEffective access: %s\n" % (res, "DENY" if res in ("internet-access", "ai-access") else "ALLOW"))
        return policy_change_result(plane, [res], "The policy was reset")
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
        return policy_change_result(plane, [res], "The Rule was deleted")
    if res == "ai-access":
        _require_server(plane, "AI Access policy")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset ai-access <RULE>|policy")
        if len(rest) >= 3:
            raise ControlPlaneError("Usage: unset ai-access <RULE>|policy")
        row = plane.conn.execute(
            "SELECT * FROM ai_policy_rules WHERE name = ? COLLATE NOCASE", (rest[1],)
        ).fetchone()
        if not row:
            raise ControlPlaneError(v24.cli_error("Rule '%s' was not found." % rest[1]))
        from drlink_control_cli import _run

        result = _run(v24.unset_ai_access_rule, plane, rest[1])
        if isinstance(result, dict) and result.get("cancelled"):
            return 1
        sys.stdout.write("AI Access Rule deleted: %s\n" % rest[1])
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
    if res == "managed-host":
        _require_server(plane, "Managed Hosts")
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset managed-host <HOST>")
        if len(rest) > 2:
            if len(rest) == 4 and rest[2] == "remote-service-request":
                result = v24.cancel_managed_remote_service_request(plane, rest[1], rest[3])
                if result.get("cancel_requested"):
                    sys.stdout.write(
                        "Remote Service request %s was already delivered to the Agent. Cancel requested; "
                        "the Agent reports whether it was applied.\n" % result["id"])
                else:
                    sys.stdout.write("Remote Service request cancelled: %s\n" % result["id"])
                return 0
            if len(rest) != 4 or rest[2] != "remote-service":
                raise ControlPlaneError(
                    "Usage: unset managed-host <HOST> remote-service <NAME> | remote-service-request <NAME>")
            from drlink_control_cli import _confirm_from_stdin
            host = plane.require_client(rest[1])
            name = v24.validate_public_name(rest[3], "Remote Service name")
            pending = v24.pending_web_managed_record(plane,host["id"],name)
            if pending:
                if not _confirm_from_stdin("Delete Remote Service %s? Visitors can then no longer reach %s. [y/N]:" %
                                           (name,pending["public_hostname"])):
                    from drlink_control_cli import _cancelled
                    _cancelled()
                    return 1
                v24.change_pending_web_managed(plane,host["id"],name,{},cancel=True,observed=pending)
                sync_error = _sync_web(plane, pending["id"])
                sys.stdout.write("Remote Service deleted: %s\n" % name)
                return 1 if sync_error else 0
            existing = v24._managed_remote_service_definition(plane, host["id"], name)
            if existing is None:
                raise ControlPlaneError("Remote Service not found on this Managed Host.")
            if not _confirm_from_stdin(
                "Delete Remote Service %s on %s (endpoint port %s)? "
                "The Agent will remove its configuration and release the endpoint. Continue? [y/N]:"
                % (name, host["label"] or host["id"], existing["endpoint_port"])):
                from drlink_control_cli import _cancelled
                _cancelled()
                return 1
            result = v24.queue_managed_remote_service(plane, host["id"], name, delete=True,
                                                      expected_definition=existing)
            sys.stdout.write("Remote Service deletion request: %s (PENDING Agent application)\n" % result["id"])
            return 0
        from drlink_control_cli import _run
        result = _run(plane.unset_managed_host, rest[1])
        if result.get("cancelled"):
            return 1
        host = (result.get("entity") or {}).get("name") or rest[1]
        sys.stdout.write("Managed Host removed: %s\n" % host)
        return 0
    if res == "remote-service":
        _require_agent(plane)
        if len(rest) < 2:
            raise ControlPlaneError("Usage: unset remote-service <NAME>")
        from drlink_control_cli import _confirm_from_stdin, _stdin_is_interactive

        name = v24.validate_public_name(rest[1], "Remote Service name")
        pending = v24.resolve_agent_pending_web_for_edit(plane,name)
        if pending:
            if not _stdin_is_interactive():
                raise ControlPlaneError(
                    "unset remote-service requires interactive confirmation.\n"
                    "This deletes %s, and visitors can then no longer reach %s.\n"
                    "Run interactively and answer y, or add --yes.\n"
                    "No changes were applied." % (name,pending["public_hostname"]))
            sys.stdout.write(
                "Delete Remote Service\n"
                "=====================\n\n"
                "Remote Service: %s\n"
                "Hostname: %s\n"
                "Visitors can then no longer reach this hostname.\n\n" % (name,pending["public_hostname"]))
            if not _confirm_from_stdin("Continue? [y/N]:"):
                from drlink_control_cli import _cancelled
                _cancelled()
                return 1
            v24.change_pending_web_agent(plane,name,{},cancel=True,observed=pending)
            sys.stdout.write("Remote Service deleted: %s\n" % name)
            return 0
        if not plane.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone():
            raise ControlPlaneError(v24.cli_error("Remote Service '%s' was not found." % name,
                next_step="Run: show remote-services"))
        if not _stdin_is_interactive():
            sys.stderr.write(
                "ERROR: unset remote-service requires interactive confirmation.\n"
                "This deletes the Agent Remote Service and removes or queues removal of its Server publication.\n"
                "Run interactively and answer y, or add --yes.\n"
                "No changes were applied.\n"
            )
            return 1
        reviewed = v24.agent_service_definition(plane, name)
        sys.stdout.write(
            "Delete Remote Service\n"
            "=====================\n\n"
            "Remote Service: %s\n"
            "This deletes the Agent configuration and removes or queues removal of its Server publication.\n\n"
            % name
        )
        if not _confirm_from_stdin("Continue? [y/N]:"):
            from drlink_control_cli import _cancelled
            _cancelled()
            return 1
        _agent_operation_progress("Removing Remote Service; checking Server connectivity and local runtime...")
        with _agent_operation_wait_progress("Removing Remote Service"):
            reachable = v24.detect_server_reachable(plane, plane.root)
            v24.unset_remote_service_agent(
                plane, name, root=plane.root, server_reachable=reachable,
                expected_definition=reviewed,
            )
        # The Server can answer the first question and not the second: what is stored counts.
        waits = plane.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name = ? COLLATE NOCASE AND delete_pending = 1", (name,)).fetchone()
        sys.stdout.write(
            "Remote Service deleted: %s\n" % name
            if not waits
            else "Remote Service local configuration deleted: %s\nDeletion will synchronize when the Server is reachable.\n"
            % name
        )
        return 0
    return None


def handle_test(plane: ControlPlane, rest: list[str]) -> Optional[int]:
    if not rest:
        return None
    res = rest[0]
    extra = rest[1:]
    if not extra and res in ("remote-access", "internet-access", "ai-access"):
        from drlink_v24_wizard import run_policy_test_wizard, wizard_available

        _require_server(plane, _policy_resource_label(res))
        if wizard_available():
            return run_policy_test_wizard(plane, res)
    if res == "remote-access":
        _require_server(plane, "Remote Access policy")
        kv = v24.parse_kv_tokens(extra, allowed={"source", "destination", "service"},
                                 resource="Remote Access test", allowed_hint="source, destination, service")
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
                v24.tested_remote_service(plane, kv["destination"], kv["service"]),
            )
        )
        return 0
    if res == "internet-access":
        _require_server(plane, "Internet Access policy")
        kv = v24.parse_kv_tokens(extra, allowed={"source", "destination", "service"},
                                 resource="Internet Access test", allowed_hint="source, destination, service")
        for req in ("source", "destination", "service"):
            if req not in kv:
                raise ControlPlaneError(
                    "Usage: test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>"
                )
        evaluation = v24.evaluate_selector_policy(
            plane,
            "internet",
            source_name=kv["source"],
            destination_name=kv["destination"],
            service_name=kv["service"],
        )
        sys.stdout.write(
            v24.format_policy_test(
                "internet",
                evaluation,
                {"source": kv["source"], "destination": kv["destination"], "service": kv["service"]},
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
        if plane.get_principal(kv["source"]) is None:
            raise ControlPlaneError("AI Identity '%s' was not found. Find one: show ai-identities" % kv["source"])
        # The same names a Rule accepts: This Server, a Managed Host or Network Object or
        # Group, and a base permission, Permission Object or Permission Group.
        if (kv["destination"] != v24.SERVER_SELF_TARGET and not plane.get_object(kv["destination"])
                and not plane.get_object_group(kv["destination"])):
            raise ControlPlaneError("Destination '%s' was not found. Find one: show managed-hosts, or show network-objects"
                                    % kv["destination"])
        if (kv["permission"].strip().lower() not in v24.PERMISSIONS
                and not v24.get_permission_object(plane, kv["permission"])
                and not v24.get_permission_group(plane, kv["permission"])):
            raise ControlPlaneError("Permission '%s' was not found. Find one: show permission-objects, or show permission-groups"
                                    % kv["permission"])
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
        rendered = v24.format_policy_test("ai", evaluation, selectors)
        native = kv["destination"] == v24.SERVER_SELF_TARGET
        if native:
            rendered = rendered.replace("Readiness   :", "Policy readiness:").replace("Effective Result:", "Policy Result:")
        sys.stdout.write(rendered + v24.macos_link_note(plane, kv["destination"], [kv.get("path") or ""]))
        from drlink_ai_readiness import explain_denial
        missing = explain_denial(plane, kv["source"], kv["destination"])
        if missing:
            sys.stdout.write("Readiness of the execution on %s:\n  %s\n" % (kv["destination"], missing.replace("\n", "\n  ")))
        if native:
            sys.stdout.write("Configured execution grants (policy + local account + path):\n")
            for grant in plane.native_mcp_grant_test(kv["source"],kv["permission"],kv.get("path")):
                sys.stdout.write("  %s: %s (%s)%s\n" % (grant["permission"],grant["result"],grant["reason"],
                                 " account="+grant["account"] if grant.get("account") else ""))
        sys.stdout.write("Live OS execution: NOT TESTED (test ai-access evaluates saved policy and readiness only; it does not run an OS operation).\n")
        sys.stdout.write("Run an authenticated MCP operation to verify actual execution, then: show ai-access-log\n")
        return 0
    return None

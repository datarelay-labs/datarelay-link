#!/usr/bin/env python3
"""Private Unix-socket adapter from the Rust MCP service to the Python authority.

This process owns no public HTTP listener and no database connection of its own.
It delegates identity, current AI Access evaluation, execution, jobs and audit to
the existing MCPBridge/ControlPlane instance.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import signal
import socketserver
import stat
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import drlink_mcp_bridge as bridge_module  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import (  # noqa: E402
    AI_JOB_SPOOL_RETENTION_MAX_SECONDS,
    AI_JOB_SPOOL_RETENTION_MIN_SECONDS,
    ai_job_spool_retention_seconds,
)

MAX_FRAME = 2 * 1024 * 1024
#: sysexits EX_CONFIG; the systemd unit does not restart the service on it.
EXIT_CONFIG = 78


class ControlError(Exception):
    pass


def _peer_identity(connection: socket.socket) -> tuple[int, int]:
    if not hasattr(socket, "SO_PEERCRED"):
        raise ControlError("peer credentials are unavailable on this platform")
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    pid, uid, _gid = __import__("struct").unpack("3i", raw)
    return pid, uid


def owner_sweep(bridge, peer_pid: int) -> dict:
    """Tell the native service, and only it, whether withdrawals are still being enforced."""
    if peer_pid != os.getppid():
        return {"ok": False, "kind": "invalid_request"}
    runtime = getattr(bridge, "_native_full", None)
    return {"ok": True, "current": runtime is None or runtime.sweep_is_current()}


def invoke_tool(bridge, principal, name: str, arguments: dict) -> dict:
    """Run one authenticated tool call and map its outcome to a Control Plane response.

    This is the only place that turns tool-call exceptions into the response the public
    Rust listener relays, so behaviour tests exercise exactly what production returns.
    """
    try:
        return {"ok": True, "result": bridge.call_tool(principal, name, arguments)}
    except bridge_module._BusyError:
        return {"ok": False, "kind": "busy", "retry_after_ms": bridge_module.BUSY_RETRY_AFTER_MS}
    except bridge_module._DispatchedJobError as exc:
        cause = exc.__cause__ or exc
        correlation_id = bridge_module._log_internal_error(
            cause, tool=name, correlation_id=exc.correlation_id,
            job_id=exc.job_id, what="dispatched job error",
        )
        return {"ok": False, "kind": "internal", "correlation_id": correlation_id,
                "job_id": exc.job_id, "retryable": False}
    except ControlPlaneError as exc:
        return {"ok": True, "result": bridge_module._text_result("DENY: %s" % exc, is_error=True)}
    except Exception as exc:
        correlation_id = bridge_module._log_internal_error(exc, tool=name)
        return {"ok": False, "kind": "internal", "correlation_id": correlation_id}


def _dispatch(bridge, request: dict) -> dict:
    op = request.get("op")
    if op == "health":
        status = bridge.plane.status()
        return {"ok": True, "status": status}
    if op == "authenticate":
        token = request.get("bearer")
        if not isinstance(token, str) or not token:
            return {"ok": False, "kind": "unauthorized"}
        principal = bridge.authenticate({"Authorization": "Bearer " + token})
        return ({"ok": True, "principal": str(principal["name"])}
                if principal is not None else {"ok": False, "kind": "unauthorized"})
    if op == "describe_tools":
        return {"ok": True, "tools": [
            bridge_module._tool_descriptor(*entry)
            for entry in bridge_module.TOOL_DEFS
        ]}
    if op == "oauth_metadata":
        return {"ok": True, "resource": bridge.oauth_metadata(), "authorization_server": bridge.as_metadata(),
                "base": bridge.canonical_public_base()}
    if op == "oauth_register":
        metadata = request.get("metadata")
        if not isinstance(metadata, dict):
            return {"ok": False, "kind": "invalid_client_metadata"}
        try:
            return {"ok": True, "client": bridge.register_oauth_client(metadata)}
        except ControlPlaneError as exc:
            return {"ok": False, "kind": "invalid_client_metadata", "description": str(exc)}
    if op == "oauth_token":
        fields = request.get("fields")
        if not isinstance(fields, dict):
            return {"ok": False, "kind": "invalid_request"}
        try:
            issued = bridge.issue_oauth_token(fields)
        except ControlPlaneError as exc:
            return {"ok": False, "kind": "invalid_request", "description": str(exc)}
        if issued is not None:
            return {"ok": True, "token": issued}
        grant = fields.get("grant_type")
        if grant == "client_credentials":
            kind = "invalid_client"
        elif grant in ("authorization_code", "refresh_token"):
            kind = "invalid_grant"
        else:
            kind = "unsupported_grant_type"
        return {"ok": False, "kind": kind}
    if op == "oauth_revoke":
        token = request.get("token")
        bridge.revoke_oauth_credential(str(token or ""))
        return {"ok": True}
    if op == "oauth_authorize":
        fields = request.get("fields")
        peer = request.get("peer")
        forwarded = request.get("forwarded_headers")
        if not isinstance(fields, dict) or not isinstance(peer, str) or not isinstance(forwarded, dict):
            return {"ok": False, "kind": "invalid_request"}
        source = bridge_module.trusted_oauth_source(peer, forwarded)
        requested_scopes = tuple(x for x in str(fields.get("scope") or " ".join(bridge_module.OAUTH_SUPPORTED_SCOPES)).split() if x)
        if bridge_module.OAUTH_PRIMARY_SCOPE not in requested_scopes or any(x not in bridge_module.OAUTH_SUPPORTED_SCOPES for x in requested_scopes):
            return {"ok": False, "kind": "invalid_scope", "description": "supported scopes: %s" % " ".join(bridge_module.OAUTH_SUPPORTED_SCOPES)}
        if str(fields.get("code_challenge_method") or "S256") != "S256":
            return {"ok": False, "kind": "invalid_request", "description": "code_challenge_method must be S256"}
        try:
            resource = bridge._require_canonical_resource(str(fields.get("resource") or ""))
            pending = bridge.plane.create_oauth_pending(
                client_id=str(fields.get("client_id") or ""),
                redirect_uri=str(fields.get("redirect_uri") or ""),
                code_challenge=str(fields.get("code_challenge") or ""),
                resource=resource, state=str(fields.get("state") or ""),
                source=source, scope=" ".join(requested_scopes),
            )
        except bridge_module.OAuthPendingCapacityError as exc:
            return {"ok": False, "kind": exc.oauth_error, "description": str(exc), "status": 503}
        except bridge_module.OAuthScopeError as exc:
            return {"ok": False, "kind": exc.oauth_error, "description": str(exc)}
        except ControlPlaneError as exc:
            return {"ok": False, "kind": "invalid_request", "description": str(exc)}
        auto = (os.environ.get("DRLINK_OAUTH_AUTO_APPROVE") == "1" and
                bridge_module.oauth_auto_approval_allowed(peer, source, forwarded))
        if auto and not pending.get("unbound"):
            try:
                approved = bridge.plane.approve_oauth_pending(pending["id"], retain_for_browser=False)
                return {"ok": True, "kind": "approved", "approved": approved, "base": bridge.canonical_public_base()}
            except ControlPlaneError as exc:
                return {"ok": False, "kind": "access_denied", "description": str(exc)}
        hint = bridge_module.oauth_operator_approval_command(bridge.plane, pending["id"], unbound=bool(pending.get("unbound")))
        return {"ok": True, "kind": "pending", "id": pending["id"],
                "completion_token": pending["completion_token"], "approval_command": hint}
    if op == "oauth_complete":
        token = request.get("token")
        if not isinstance(token, str) or not token:
            return {"ok": False, "kind": "invalid_request", "description": "missing completion token"}
        try:
            result = bridge.plane.complete_oauth_pending_browser(token)
        except ControlPlaneError as exc:
            return {"ok": False, "kind": "invalid_request", "description": str(exc)}
        if result.get("status") == "pending":
            result["approval_command"] = bridge_module.oauth_operator_approval_command(
                bridge.plane, str(result.get("id") or ""), unbound=bool(result.get("unbound", True)))
        result["base"] = bridge.canonical_public_base()
        return {"ok": True, "result": result}
    if op in ("agent_claim", "agent_complete"):
        token = request.get("bearer")
        if not isinstance(token, str) or not token:
            return {"ok": False, "kind": "unauthorized"}
        client_id = bridge.authenticate_agent({"Authorization": "Bearer " + token})
        if client_id is None:
            return {"ok": False, "kind": "unauthorized"}
        body = request.get("body")
        if not isinstance(body, dict):
            return {"ok": False, "kind": "invalid_request"}
        if op == "agent_claim":
            try:
                limit = int(body.get("limit") or 4)
                wait_ms = bridge_module.clamp_claim_wait_ms(body.get("wait_ms"))
                if wait_ms:
                    jobs = bridge.plane.claim_ai_jobs_held(client_id, limit, wait_ms)
                else:
                    with bridge._lock:
                        jobs = bridge.plane.claim_ai_jobs(client_id, limit)
                return {"ok": True, "jobs": jobs}
            except ControlPlaneError as exc:
                return {"ok": False, "kind": "denied", "description": str(exc)}
            except (TypeError, ValueError):
                return {"ok": False, "kind": "invalid_request"}
        try:
            result = body.get("result") or {}
            with bridge._lock:
                bridge._job_results[str(body.get("id") or "")] = result
                bridge.plane.complete_ai_job(
                    str(body.get("id") or ""), client_id, result,
                    claim_token=body.get("claim_token"), attempt_id=body.get("attempt_id"),
                )
            return {"ok": True}
        except ControlPlaneError as exc:
            return {"ok": False, "kind": "denied", "description": str(exc)}
    if op != "call_tool":
        return {"ok": False, "kind": "invalid_operation"}

    token = request.get("bearer")
    name = request.get("name")
    arguments = request.get("arguments")
    if not isinstance(token, str) or not token or not isinstance(name, str):
        return {"ok": False, "kind": "unauthorized"}
    if not isinstance(arguments, dict):
        return {"ok": False, "kind": "invalid_arguments"}
    principal = bridge.authenticate({"Authorization": "Bearer " + token})
    if principal is None:
        return {"ok": False, "kind": "unauthorized"}
    return invoke_tool(bridge, principal, name, arguments)


def serve_control_socket(path: str, root: str | None = None) -> None:
    socket_path = Path(path)
    if not socket_path.is_absolute():
        raise SystemExit("control socket path must be absolute")
    if len(os.fsencode(socket_path)) >= 104:
        raise SystemExit("control socket path is too long")
    try:
        existing = socket_path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        raise SystemExit("control socket path already exists; refusing to replace it")

    bridge = bridge_module.MCPBridge(root=root, auto_agents=False)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                peer_pid, peer_uid = _peer_identity(self.request)
                if peer_uid != os.geteuid():
                    return
                raw = self.rfile.readline(MAX_FRAME + 1)
                if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                    return
                request = json.loads(raw.decode("utf-8"))
                if not isinstance(request, dict):
                    response = {"ok": False, "kind": "invalid_request"}
                elif request.get("op") == "owner_sweep":
                    # No database access: a slow query must not look like a dead sweep.
                    response = owner_sweep(bridge, peer_pid)
                else:
                    scope = getattr(bridge.plane, "request_scope", None)
                    if scope is None:
                        response = _dispatch(bridge, request)
                    else:
                        with scope():
                            response = _dispatch(bridge, request)
                encoded = json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n"
                if len(encoded) <= MAX_FRAME:
                    self.wfile.write(encoded)
            except Exception:
                return

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = False
        allow_reuse_address = False
        request_queue_size = 128

    socket_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    server = Server(str(socket_path), Handler)
    bound = socket_path.lstat()
    os.chmod(socket_path, 0o600, follow_symlinks=False)
    previous_handlers = {}

    def request_shutdown(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    for signum in (signal.SIGTERM, signal.SIGINT):
        previous_handlers[signum] = signal.signal(signum, request_shutdown)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        server.server_close()
        try:
            now = socket_path.lstat()
        except FileNotFoundError:
            now = None
        if (now is not None and stat.S_ISSOCK(now.st_mode)
                and (now.st_dev, now.st_ino) == (bound.st_dev, bound.st_ino)):
            socket_path.unlink(missing_ok=True)
        bridge.close()


def configuration_error() -> str | None:
    """Return operator guidance when the service environment is invalid."""
    try:
        ai_job_spool_retention_seconds()
    except ControlPlaneError as exc:
        return (
            "ERROR: MCP configuration: %s\n"
            "Fix: set DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS to whole seconds between %d and %d, or remove it "
            "to keep results for the default 7 days (sudo systemctl edit drlink-mcp-bridge), then run: "
            "sudo systemctl restart drlink-mcp-bridge\n"
            "Stored job results were not changed."
            % (exc, AI_JOB_SPOOL_RETENTION_MIN_SECONDS, AI_JOB_SPOOL_RETENTION_MAX_SECONDS)
        )
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Private Data Relay Link MCP control adapter")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--socket")
    mode.add_argument("--check-config", action="store_true",
                      help="validate the service environment and exit without serving")
    parser.add_argument("--root")
    args = parser.parse_args(argv)
    problem = configuration_error()
    if problem is not None:
        print(problem, file=sys.stderr)
        return EXIT_CONFIG
    if args.check_config:
        return 0
    serve_control_socket(args.socket, args.root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

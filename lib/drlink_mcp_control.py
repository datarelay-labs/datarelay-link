#!/usr/bin/env python3
"""Private Unix-socket adapter from the Rust MCP service to the Python authority.

This process owns no public HTTP listener and no database connection of its own.
It delegates identity, current AI Access evaluation, execution, jobs and audit to
the existing MCPBridge/ControlPlane instance.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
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
from drlink_control_plane import OAuthClientAuthError  # noqa: E402
from drlink_control_plane import (  # noqa: E402
    AI_JOB_SPOOL_RETENTION_MAX_SECONDS,
    AI_JOB_SPOOL_RETENTION_MIN_SECONDS,
    ai_job_spool_retention_seconds,
)

MAX_FRAME = 2 * 1024 * 1024  # a request
MAX_ANSWER_FRAME = 4 * 1024 * 1024  # a file of 1 MiB as Base64, once as structured content and once as text
#: sysexits EX_CONFIG; the systemd unit does not restart the service on it.
EXIT_CONFIG = 78
# Mirrors the sum of the Rust transport lane capacities. No unbounded queue.
CONTROL_WORKERS = 160
FRAME_TIMEOUT = 5.0


class ControlError(Exception):
    pass


def _peer_identity(connection: socket.socket):
    if not hasattr(socket, "SO_PEERCRED"):
        raise ControlError("peer credentials are unavailable on this platform")
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    pid, uid, _gid = __import__("struct").unpack("3i", raw)
    return pid, uid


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
    if op == "runtime_metrics":
        from drlink_mcp_runtime import runtime_metrics_snapshot
        return {"ok": True, "runtime_metrics": runtime_metrics_snapshot()}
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
        except OAuthClientAuthError:
            return {"ok": False, "kind": "invalid_client"}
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
                # The durable job/spool transition validates the current owner,
                # claim and attempt before making output available. The waiter
                # consumes only the verified spool, never an unverified cache.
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


class BoundedControlServer(socketserver.UnixStreamServer):
    """Reusable bounded workers behind the native admission lanes.

    The socket is private; the Rust server retains one transport permit
    until each authority exchange finishes, even if the HTTP waiter drops.
    No queued request is retried. A saturated private listener closes the
    unadmitted connection; the public transport reports unavailable.
    """
    allow_reuse_address = False
    request_queue_size = 128

    def __init__(self, address, handler):
        self._slots = threading.BoundedSemaphore(CONTROL_WORKERS)
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=CONTROL_WORKERS, thread_name_prefix="mcp-control")
        try:
            super().__init__(address, handler)
        except BaseException:
            self._pool.shutdown(wait=True)
            raise

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._process_request, request, client_address)
        except BaseException:
            self._slots.release()
            self.shutdown_request(request)
            raise

    def _process_request(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            try:
                self.shutdown_request(request)
            finally:
                self._slots.release()

    def server_close(self):
        try:
            super().server_close()
        finally:
            self._pool.shutdown(wait=True)


UEI_SECURITY_FLOOR = 2


def _load_server_approval(base):
    from frp_server_config import load_server_execution_record,ConfigError
    from drlink_control_db import execution_maintenance_pending
    if execution_maintenance_pending(base):
        return None
    try:
        record=load_server_execution_record(base)
        return record["profile"] if record is not None else None
    except ConfigError as exc:
        raise ControlPlaneError("Invalid Server execution approval") from exc


def _reject_legacy_server_after_approval(root):
    # Compatibility for installations not yet migrated. A retained approval
    # or withdrawal marker may never silently select legacy execution.
    from frp_server_config import server_legacy_execution_disabled,ConfigError
    try:
        if server_legacy_execution_disabled(root):
            raise ControlError("Native Server execution owner required after approval migration")
    except (ConfigError,OSError,ValueError) as exc:
        raise ControlError("Server execution configuration unavailable") from exc


def _native_server_runtime(root,unit,parent_pid):
    from drlink_agent_jobs import ParentOwnerWatchdog,JobSupervisor
    from drlink_mcp_full_control import NativeServerRuntime
    base=Path(root or "/").absolute()
    if base.resolve(strict=True)!=base:
        raise ControlError("Server root must be canonical")
    # Check before the supervisor can create/chmod anything. Existing
    # runtime directory is required; no permission repair or symlink follow.
    runtime=base/"var/lib/drlink"
    for directory in (runtime,*runtime.parents):
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            if not (directory==Path("/tmp") and info.st_uid==0 and stat.S_ISDIR(info.st_mode) and info.st_mode&stat.S_ISVTX):
                raise ControlError("Unsafe Server job state directory")
    jobroot=runtime/"server-jobs"
    try:info=jobroot.lstat()
    except FileNotFoundError:info=None
    if info is not None and (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o700):
        raise ControlError("Unsafe existing Server job state")
    watchdog=ParentOwnerWatchdog(unit,parent_pid)
    # A withdrawn/absent approval is valid but denies execution. Malformed
    # or foreign records must not be accepted at startup.
    _load_server_approval(base)
    supervisor=JobSupervisor(str(jobroot),keep_latest_output=True)
    try:
        supervisor._assert_native_root()
        supervisor.recover()
        supervisor.attach_owner_watchdog(watchdog)
        runtime=NativeServerRuntime(supervisor=supervisor,
            profile_reader=lambda:_load_server_approval(base),policy_root=str(base))
        return runtime,watchdog
    except BaseException:
        supervisor.detach()
        raise


def serve_control_socket(path: str, root: str | None = None, *,
                         native_owner_unit=None, native_owner_pid=None) -> None:
    # The Rust listener starts only after this authority creates its private
    # socket. Reject invalid retention before DB recovery or socket creation.
    ai_job_spool_retention_seconds()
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

    runtime=watchdog=None
    if native_owner_unit is not None or native_owner_pid is not None:
        if not native_owner_unit or native_owner_pid is None:
            raise ControlError("Incomplete Native Server owner")
        runtime,watchdog=_native_server_runtime(root,native_owner_unit,native_owner_pid)
        root=str(Path(root or "/").absolute())
    else:
        _reject_legacy_server_after_approval(root)
    try:
        bridge = bridge_module.MCPBridge(root=root, auto_agents=False,native_server_runtime=runtime)
        if runtime is not None:
            from drlink_control_db import activate_uei_global_cutover
            with bridge.plane.batch():
                activate_uei_global_cutover(bridge.plane.conn)
    except BaseException:
        if runtime is not None:runtime.close()
        raise

    # The network-facing owner gives up root after this authority has started.
    allowed_uids, network_gid = {os.geteuid()}, None
    if os.geteuid() == 0 and os.environ.get("DRLINK_MCP_RUN_AS"):
        import pwd

        account = pwd.getpwnam(os.environ["DRLINK_MCP_RUN_AS"])
        allowed_uids.add(account.pw_uid)
        network_gid = account.pw_gid

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            request = None
            try:
                peer_pid,peer_uid = _peer_identity(self.request)
                if peer_uid not in allowed_uids:
                    return
                self.request.settimeout(FRAME_TIMEOUT)
                raw = self.rfile.readline(MAX_FRAME + 1)
                if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                    return
                request = json.loads(raw.decode("utf-8"))
                # Authoritative execution retains its own timeout. Ingress
                # and response transport deadlines do not cancel durable jobs.
                self.request.settimeout(None)
                if not isinstance(request, dict):
                    response = {"ok": False, "kind": "invalid_request"}
                elif request.get("op")=="native_owner_sweep":
                    # Private exact parent only, no public dispatch mapping.
                    if watchdog is None or set(request)!={"op"} or peer_pid!=watchdog.pid:
                        response={"ok":False,"kind":"invalid_request"}
                    else:
                        response={"ok":True,"proof":watchdog.proof(peer_pid)}
                else:
                    scope = getattr(bridge.plane, "request_scope", None)
                    if scope is None:
                        response = _dispatch(bridge, request)
                    else:
                        with scope():
                            response = _dispatch(bridge, request)
                encoded = json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n"
                if len(encoded) > MAX_ANSWER_FRAME:
                    raise ValueError("answer of %d bytes is over the limit" % len(encoded))
                self.request.settimeout(FRAME_TIMEOUT)
                self.wfile.write(encoded)
            except Exception as exc:
                # The listener answers a closed connection with "unavailable"; the reason is only known here.
                known = request.get("op") if isinstance(request, dict) else None
                bridge_module._log_internal_error(
                    exc, tool="-", what="control operation %s failed" % (
                        known if isinstance(known, str) and re.fullmatch("[a-z_]{1,40}", known) else "unknown"))

    socket_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    server = BoundedControlServer(str(socket_path), Handler)
    bound = socket_path.lstat()
    if network_gid is None:
        os.chmod(socket_path, 0o600)
    else:
        for path, mode in ((socket_path.parent, 0o710), (socket_path, 0o660)):
            # Only root writes in this directory. Older C libraries cannot change
            # the mode of a path without following a link.
            os.chown(path, 0, network_gid, follow_symlinks=False)
            os.chmod(path, mode)
    previous_handlers = {}

    def request_shutdown(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    for signum in (signal.SIGTERM, signal.SIGINT):
        previous_handlers[signum] = signal.signal(signum, request_shutdown)
    try:
        bridge.start_job_sweeper()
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
            "ERROR: MCP configuration error: %s\n"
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
    parser.add_argument("--native-owner-unit")
    parser.add_argument("--native-owner-pid",type=int)
    args = parser.parse_args(argv)
    problem = configuration_error()
    if problem is not None:
        print(problem, file=sys.stderr)
        return EXIT_CONFIG
    if args.check_config:
        return 0
    try:
        serve_control_socket(args.socket, args.root,
            native_owner_unit=args.native_owner_unit,native_owner_pid=args.native_owner_pid)
    except ControlPlaneError as exc:
        raise SystemExit("configuration error: %s" % exc) from None
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Portable Agent lifecycle intent and reconnect reconciliation worker."""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import shutil
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Optional

VALID_INTENTS = frozenset({"running", "paused"})
DEFAULT_IDLE_SECONDS = 30
DEFAULT_RETRY_SECONDS = 5
MAX_RETRY_SECONDS = 60


def lifecycle_state_path(root: Optional[str] = None) -> Path:
    if root and str(root) not in ("", "/"):
        return Path(root) / "var/lib/drlink/agent-lifecycle.json"
    mac_root = str(os.environ.get("FRP_MACOS_STATE_ROOT") or "").strip()
    if mac_root:
        return Path(mac_root) / "state/agent-lifecycle.json"
    if platform.system().lower() == "darwin":
        return Path("/Library/Application Support/drlink/state/agent-lifecycle.json")
    return Path("/var/lib/drlink/agent-lifecycle.json")

def load_lifecycle_intent(root: Optional[str] = None) -> str:
    """"running", "paused", or "unknown" for a record that exists and cannot be read."""
    path = lifecycle_state_path(root)
    try:
        intent = json.loads(path.read_text(encoding="utf-8"))["intent"]
    except FileNotFoundError:
        return "running"
    except (OSError, ValueError, KeyError, TypeError):
        return "unknown"
    return intent if intent in VALID_INTENTS else "unknown"


def set_lifecycle_intent(intent: str, root: Optional[str] = None) -> Path:
    value = str(intent or "").strip().lower()
    if value not in VALID_INTENTS:
        raise ValueError("lifecycle intent must be running or paused")
    path = lifecycle_state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    payload = {
        "schema": 1,
        "intent": value,
        "updated_at": int(time.time()),
    }
    with open(tmp, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(payload, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path

def reconciliation_needed(plane) -> bool:
    # An allocated DEGRADED service with runtime_verified=0 is a verification
    # retry, not an instruction to replay the complete desired runtime.
    # local_verification_retry_needed() handles that case through the signed
    # server_verification_only path so one pending verification cannot demote
    # already working proxies on every lifecycle-worker cycle.
    row = plane.conn.execute(
        "SELECT COUNT(*) AS n FROM agent_remote_services "
        "WHERE delete_pending = 1 OR pending_allocation = 1 "
        "OR (enabled = 1 AND (endpoint_port IS NULL "
        "OR (upper(status) = 'HEALTHY' AND runtime_verified = 0) "
        "OR upper(status) NOT IN ('HEALTHY', 'DEGRADED') "
        "OR (upper(status) = 'DEGRADED' AND "
        "reason LIKE '%Server unreachable%')))"
    ).fetchone()
    return bool(row and int(row["n"] or 0) > 0)


def local_verification_retry_needed(plane) -> bool:
    """Retry a stable DEGRADED claim even when Server heartbeat asks for no replay."""
    row = plane.conn.execute(
        "SELECT 1 FROM agent_remote_services "
        "WHERE enabled = 1 AND delete_pending = 0 AND pending_allocation = 0 "
        "AND endpoint_port IS NOT NULL AND upper(status) = 'DEGRADED' "
        "AND runtime_verified = 0 LIMIT 1"
    ).fetchone()
    return row is not None


def current_runtime_verification_lost(plane, root: Optional[str] = None) -> bool:
    """A fresh management heartbeat does not prove the FRP data transport."""
    from drlink_v24_runtime import verified_remote_service_status

    rows = plane.conn.execute(
        "SELECT name FROM agent_remote_services WHERE enabled=1 "
        "AND delete_pending=0 AND pending_allocation=0 "
        "AND endpoint_port IS NOT NULL AND upper(status)='HEALTHY' "
        "AND runtime_verified=1"
    )
    return any(verified_remote_service_status(plane, row['name'], root=root)[0]
               != 'HEALTHY' for row in rows)


def heartbeat_once(root: Optional[str] = None) -> dict:
    from drlink_mgmt_sync import report_agent_lifecycle_on_server

    return report_agent_lifecycle_on_server(root=root, state="connected")


def disconnect_once(root: Optional[str] = None) -> dict:
    from drlink_mgmt_sync import report_agent_lifecycle_on_server

    return report_agent_lifecycle_on_server(root=root, state="disconnected")


def reconcile_once(root: Optional[str] = None) -> dict:
    intent = load_lifecycle_intent(root)
    if intent == "paused":
        return {"status": "PAUSED", "updated": 0}
    if intent == "unknown":
        _say("the record of a pause cannot be read (%s); nothing is started. Write it anew with: "
             "sudo drlink system resume, or: sudo drlink system pause" % lifecycle_state_path(root))
        return {"status": "DEFERRED", "updated": 0, "reason": "unreadable lifecycle record"}
    # Unix software upgrades restart this worker before their protected-state
    # verification. A stable, shared lock keeps that restart from writing a
    # runtime projection inside the upgrade's byte-preservation window.
    # Windows has a separate installer and no Unix software-upgrade barrier.
    if os.name == "nt":
        return _reconcile_once(root)
    from drlink_v24_runtime import _client_state_path
    from frp_control_locks import ExclusiveFileLock, LockTimeout

    lock = _client_state_path(root).with_name("client-software-upgrade.lock")
    with ExitStack() as locks:
        try:
            locks.enter_context(ExclusiveFileLock(lock, timeout=0))
        except LockTimeout:
            return {"status": "DEFERRED", "updated": 0}
        # A crashed Apply has released its process lock, but its transaction
        # may still own an unresolved Server generation. Do not let the worker
        # restart or reproject it before explicit authenticated recovery.
        for name, reason, recovery in (
                ("apply-pending.json", "pending Apply recovery", "sudo drlink system synchronize"),
                ("enroll-pending.json", "pending enrollment recovery", "the same installation command as before")):
            if os.path.lexists(lock.with_name(name)):
                _say("the Agent waits and shows as disconnected on the Server: %s (%s). Complete it with: %s"
                     % (reason, lock.with_name(name), recovery))
                return {"status": "DEFERRED", "updated": 0, "reason": reason}
        result = _reconcile_once(root)
    # It takes the lock of software upgrades itself, and a fault in it never stops the services.
    follow_execution_policy(root)
    return result


REPEAT_SECONDS = 600
_said: dict = {}


def _say(problem: str) -> None:
    """One line in the journal for a problem, and again only when it lasts."""
    now = time.monotonic()
    if now - _said.get(problem, float("-inf")) >= REPEAT_SECONDS:
        _said.clear()
        _said[problem] = now
        logging.getLogger(__name__).warning("%s", problem)


def rotate_macos_logs() -> None:
    """launchd bounds no log. Copy and cut, because frpc keeps the file open."""
    state = os.environ.get("FRP_MACOS_STATE_ROOT") or "/Library/Application Support/drlink"
    limit = int(os.environ.get("FRP_MACOS_LOG_MAX_BYTES") or 5242880)
    keep = int(os.environ.get("FRP_MACOS_LOG_KEEP") or 3)
    for name in ("frpc.out.log", "frpc.err.log"):
        path = Path(state) / "logs" / name
        if limit <= 0 or keep <= 0 or not path.is_file() or path.stat().st_size <= limit:
            continue
        for number in range(keep - 1, 0, -1):
            older = path.with_name("%s.%d" % (name, number))
            if older.exists():
                os.replace(older, path.with_name("%s.%d" % (name, number + 1)))
        shutil.copy2(path, path.with_name(name + ".1"))
        os.truncate(path, 0)


def follow_web_connection(heartbeat, root: Optional[str] = None) -> None:
    """Names published by hostname have their own connection; its trouble is only its own."""
    if "web_connection" not in (heartbeat or {}) or (root and str(root) != "/"):
        return
    try:
        import drlink_web_agent
        drlink_web_agent.follow(heartbeat["web_connection"])
    except Exception as exc:
        logging.getLogger(__name__).warning("web connection is not up to date: %s", exc)


# The decision about AI execution that the last signed answer carried.
_execution_decision = None


def follow_execution_policy(root: Optional[str] = None) -> bool:
    """Carry out what the Server decided about AI execution here, and report it at once."""
    global _execution_decision
    decision, _execution_decision = _execution_decision, None
    if decision is None:
        return False
    from drlink_v24_runtime import apply_execution_policy, local_execution_receipt
    before = local_execution_receipt(root)
    log = logging.getLogger(__name__)
    try:
        receipt = apply_execution_policy(decision, root)
    except Exception as exc:
        _say("AI execution is not as the Server decided: %s" % exc)
        return False
    if receipt == before:
        return False            # refused or blocked as before; the Server repeats an open decision with each answer
    log.warning("AI execution: decision %d of the Server is %s%s", receipt["serial"], receipt["state"],
                ": " + receipt["reason"] if receipt["reason"] else "")
    try:
        heartbeat_once(root)
    except Exception as exc:
        log.warning("the result is reported with the next heartbeat: %s", exc)
    return True


# Set when a heartbeat could not reach the Server. The Server only requests
# reconciliation after >AGENT_HEARTBEAT_SECONDS of silence, so a shorter outage
# in which the Server catalog changed would otherwise never reach this Agent.
_reconnect_sync_pending = False
# Whether the Server knows names of this Agent that are published by hostname.
_web_names = False


def _reconcile_once(root: Optional[str] = None) -> dict:
    global _execution_decision, _reconnect_sync_pending, _web_names
    try:
        heartbeat = heartbeat_once(root)
    except Exception:
        _reconnect_sync_pending = True
        raise
    _web_names = bool((heartbeat or {}).get("web_names"))
    _execution_decision = (heartbeat or {}).get("execution_policy")
    follow_web_connection(heartbeat, root)
    reconnect_sync = _reconnect_sync_pending
    server_requests_reconciliation = bool((heartbeat or {}).get("reconcile_required", False))
    from drlink_control_plane import ControlPlane
    from drlink_v24 import ensure_v2_schema, synchronize_agent_remote_services

    plane = ControlPlane(root)
    try:
        ensure_v2_schema(plane.conn)
        if "ack_v1" in (heartbeat or {}).get("remote_service_capabilities", []):
            from drlink_v24 import retry_managed_remote_service_receipts
            retried = retry_managed_remote_service_receipts(plane, root=root)
            if retried is not None:
                heartbeat = retried
                server_requests_reconciliation = (server_requests_reconciliation or
                                                  bool(heartbeat.get("reconcile_required")))
        requests = (heartbeat or {}).get("remote_service_requests") or []
        if requests:
            from drlink_v24 import apply_managed_remote_service_requests
            return apply_managed_remote_service_requests(plane, requests, root=root)
        local_reconciliation_needed = reconciliation_needed(plane)
        local_verification_retry = (
            not local_reconciliation_needed
            and (local_verification_retry_needed(plane)
                 or current_runtime_verification_lost(plane, root))
        )
        if (not server_requests_reconciliation and not local_reconciliation_needed
                and not local_verification_retry and not reconnect_sync):
            return {"status": "HEARTBEAT", "updated": 0}
        # A verification retry must not replay unchanged desired
        # services or replace a currently verified FRP generation. The signed
        # no-op path checks the current Agent runtime and every Server ACK;
        # missing ownership or an actual local pending change executes normal
        # full reconciliation with its original concurrency/rollback guards.
        if ((server_requests_reconciliation or local_verification_retry)
                and not local_reconciliation_needed and not reconnect_sync):
            return synchronize_agent_remote_services(
                plane, root=root, force_runtime=False,
                server_verification_only=True,
            )
        # Reconnect after a lost heartbeat: the Server catalog may have changed
        # meanwhile, so run the normal full reconciliation exactly once.
        result = synchronize_agent_remote_services(plane, root=root, force_runtime=False)
        if reconnect_sync and str((result or {}).get("status") or "").upper() != "OFFLINE":
            _reconnect_sync_pending = False
        return result
    finally:
        plane.close()

def worker(root: Optional[str] = None) -> int:
    from drlink_mgmt_sync import agent_management_transport
    with agent_management_transport():
        return _worker_loop(root)


def _worker_loop(root: Optional[str] = None) -> int:
    idle = max(5, int(os.environ.get("DRLINK_LIFECYCLE_IDLE_SECONDS") or DEFAULT_IDLE_SECONDS))
    retry = max(1, int(os.environ.get("DRLINK_LIFECYCLE_RETRY_SECONDS") or DEFAULT_RETRY_SECONDS))
    from drlink_mcp_runtime import publish_runtime_metrics
    backoff = retry
    while True:
        try:
            result = reconcile_once(root)
            publish_runtime_metrics()
            if platform.system() == "Darwin":
                rotate_macos_logs()
            status = str(result.get("status") or "").upper()
            if status in ("OFFLINE", "DEGRADED", "DEFERRED"):
                time.sleep(backoff)
                backoff = min(MAX_RETRY_SECONDS, max(retry, backoff * 2))
            else:
                backoff = retry
                # A name published on the Server should not wait for a slow round.
                time.sleep(min(idle, 10) if _web_names else idle)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            _say("the Agent could not be brought up to date: %s: %s" % (type(exc).__name__, exc))
            publish_runtime_metrics()
            time.sleep(backoff)
            backoff = min(MAX_RETRY_SECONDS, max(retry, backoff * 2))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    worker_cmd = sub.add_parser("worker")
    once_cmd = sub.add_parser("once")
    disconnect_cmd = sub.add_parser("disconnect")
    intent_cmd = sub.add_parser("set-intent")
    for item in (worker_cmd, once_cmd, disconnect_cmd, intent_cmd):
        item.add_argument("--root", default=None)
    intent_cmd.add_argument("intent", choices=sorted(VALID_INTENTS))
    args = parser.parse_args(argv)
    if args.command == "worker":
        return worker(args.root)
    if args.command == "once":
        print(json.dumps(reconcile_once(args.root), sort_keys=True))
        return 0
    if args.command == "disconnect":
        print(json.dumps(disconnect_once(args.root), sort_keys=True))
        return 0
    set_lifecycle_intent(args.intent, args.root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

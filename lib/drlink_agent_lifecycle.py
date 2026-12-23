#!/usr/bin/env python3
"""Portable Agent lifecycle intent and reconnect reconciliation worker."""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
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
    path = lifecycle_state_path(root)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "running"
    intent = str(data.get("intent") or "").strip().lower()
    return intent if intent in VALID_INTENTS else "running"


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
    tmp.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path

def reconciliation_needed(plane) -> bool:
    # An allocated DEGRADED service with runtime_verified=0 is a verification
    # retry, not an instruction to replay the complete desired runtime.
    # local_verification_retry_needed() handles that case through the signed
    # server_verification_only path so one pending verification cannot demote
    # already working proxies on every lifecycle-worker cycle.
    from frp_frontend import agent_port_web_executions
    retired=agent_port_web_executions(plane.conn)
    rows = plane.conn.execute(
        "SELECT name FROM agent_remote_services "
        "WHERE delete_pending = 1 OR pending_allocation = 1 "
        "OR (enabled = 1 AND (endpoint_port IS NULL "
        "OR (upper(status) = 'HEALTHY' AND runtime_verified = 0) "
        "OR upper(status) NOT IN ('HEALTHY', 'DEGRADED') "
        "OR (upper(status) = 'DEGRADED' AND "
        "reason LIKE '%Server unreachable%')))"
    )
    return any(row["name"].casefold() not in retired for row in rows)


def local_verification_retry_needed(plane) -> bool:
    """Retry a stable DEGRADED claim even when Server heartbeat asks for no replay."""
    from frp_frontend import agent_port_web_executions
    retired=agent_port_web_executions(plane.conn)
    rows=plane.conn.execute(
        "SELECT name FROM agent_remote_services "
        "WHERE enabled = 1 AND delete_pending = 0 AND pending_allocation = 0 "
        "AND endpoint_port IS NOT NULL AND upper(status) = 'DEGRADED' "
        "AND runtime_verified = 0"
    )
    return any(row["name"].casefold() not in retired for row in rows)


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
    if load_lifecycle_intent(root) == "paused":
        return {"status": "PAUSED", "updated": 0}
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
        for name, reason in (("apply-pending.json", "pending Apply recovery"),
                             ("enroll-pending.json", "pending enrollment recovery")):
            if os.path.lexists(lock.with_name(name)):
                return {"status": "DEFERRED", "updated": 0, "reason": reason}
        return _reconcile_once(root)


# Set when a heartbeat could not reach the Server. The Server only requests
# reconciliation after >AGENT_HEARTBEAT_SECONDS of silence, so a shorter outage
# in which the Server catalog changed would otherwise never reach this Agent.
_reconnect_sync_pending = False


def _reconcile_once(root: Optional[str] = None) -> dict:
    global _reconnect_sync_pending
    try:
        heartbeat = heartbeat_once(root)
    except Exception:
        _reconnect_sync_pending = True
        if (not root or str(root)=="/") and platform.system()=="Linux":
            # Lost management authority must not keep a detached candidate
            # alive. If the local write also fails, the supervisor's absolute
            # and monotonic deadlines remain independently enforced.
            try:
                from drlink_control_plane import ControlPlane
                from frp_frontend import withdraw_agent_rollback_launches
                failed_plane=ControlPlane(root)
                try:
                    withdraw_agent_rollback_launches(failed_plane)
                finally:
                    failed_plane.close()
            except Exception:
                logging.getLogger(__name__).warning("Port rollback withdrawal deferred to native deadline")
        raise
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
        from frp_frontend import adopt_agent_port_release
        from frp_control_locks import LockTimeout
        from drlink_control_db import ControlPlaneError
        from drlink_mgmt_sync import MgmtSyncError
        released=0
        for receipt in (heartbeat or {}).get("port_web_release_receipts",[]):
            try:
                released+=int(adopt_agent_port_release(plane,receipt,root=root,
                    observed_epoch=(heartbeat or {}).get("server_epoch")))
            except (ValueError,OSError,ControlPlaneError,MgmtSyncError,LockTimeout):
                logging.getLogger(__name__).warning("Port release adoption pending; local restrictions unchanged")
        rollback=(heartbeat or {}).get("port_web_rollback_intent")
        rollback_status=None
        if rollback is not None:
            from frp_frontend import store_agent_port_rollback_observation
            from drlink_mgmt_sync import report_agent_lifecycle_on_server
            try:
                ack=store_agent_port_rollback_observation(plane,rollback,root=root,
                    observed_epoch=heartbeat.get("server_epoch"))
                if heartbeat.get("port_web_rollback_ack")!=ack:
                    response=report_agent_lifecycle_on_server(root=root,state="connected",port_rollback_ack=ack)
                    if response.get("port_web_rollback_ack")!=ack:
                        raise ValueError("Port rollback observation unconfirmed")
                rollback_status="OBSERVED_NOT_ACTIVE"
            except (ValueError,OSError,ControlPlaneError,MgmtSyncError,LockTimeout):
                rollback_status="OBSERVATION_PENDING"
                logging.getLogger(__name__).warning("Port rollback observation pending; local restrictions unchanged")
        generation=(heartbeat or {}).get("port_web_rollback_generation")
        generation_status=None
        launch_keep=None
        adoption=(heartbeat or {}).get("port_web_rollback_adoption")
        if adoption is not None and (not root or str(root)=="/") and platform.system()=="Linux":
            try:
                from drlink_v24_runtime import _supervised_invocation
                from drlink_frpc_supervisor import read_installed_rollback_child_observation
                from frp_frontend import retain_agent_rollback_adoption,sign_agent_rollback_adoption_receipt
                from drlink_mgmt_sync import report_agent_lifecycle_on_server
                invocation=_supervised_invocation(root)
                observation=read_installed_rollback_child_observation(invocation) if invocation else None
                if observation is None:
                    raise ValueError("rollback adoption has no live native child")
                retain_agent_rollback_adoption(plane,adoption,observation,root=root,
                    observed_epoch=heartbeat.get("server_epoch"))
                launch_keep=adoption["grant_digest"]
                generation_status="ADOPTION_RETAINED"
                if observation.get("adoption_digest")==adoption["digest"]:
                    receipt=sign_agent_rollback_adoption_receipt(plane,adoption,observation,root=root)
                    confirmed=report_agent_lifecycle_on_server(root=root,state="connected",
                        port_rollback_adoption_receipt=receipt)
                    if (confirmed.get("port_web_rollback_adoption")!=adoption or
                            confirmed.get("port_web_rollback_adoption_receipt")!=receipt):
                        raise ValueError("rollback adopted child receipt not confirmed")
                    generation_status="ADOPTED_CHILD_OBSERVED"
            except (ValueError,OSError,RuntimeError,ControlPlaneError,MgmtSyncError,LockTimeout,KeyError,TypeError):
                launch_keep=None
                generation_status="GENERATION_PENDING"
                logging.getLogger(__name__).warning("Port rollback adoption pending; candidate fenced")
        elif generation is not None and adoption is None:
            from frp_frontend import store_agent_port_rollback_generation
            from drlink_mgmt_sync import report_agent_lifecycle_on_server
            try:
                receipt=store_agent_port_rollback_generation(plane,generation,root=root,
                    observed_epoch=heartbeat.get("server_epoch"))
                authority=heartbeat
                if heartbeat.get("port_web_rollback_generation_ack")!=receipt:
                    authority=report_agent_lifecycle_on_server(root=root,state="connected",
                        port_rollback_generation_ack=receipt)
                    if authority.get("port_web_rollback_generation_ack")!=receipt:
                        raise ValueError("Port rollback generation observation unconfirmed")
                generation_status="GENERATION_STAGED"
                grant=authority.get("port_web_rollback_registration_grant")
                if grant is not None:
                    from frp_frontend import store_agent_port_rollback_registration
                    store_agent_port_rollback_registration(plane,generation,grant,root=root,
                        observed_epoch=heartbeat.get("server_epoch"))
                    generation_status="REGISTRATION_PROOF_RETAINED"
                    # Only a fresh authenticated delivery may arm the native
                    # supervisor. Isolated roots and non-Linux clients never launch.
                    if (not root or str(root)=="/") and platform.system()=="Linux":
                        from drlink_v24_runtime import _supervised_invocation
                        from drlink_mcp_tls import _native_boot_id
                        from frp_frontend import retain_agent_rollback_launch
                        invocation=_supervised_invocation(root)
                        if invocation:
                            launch=retain_agent_rollback_launch(plane,generation,grant,
                                invocation=invocation,boot_id=_native_boot_id())
                            if launch["state"]!="WITHDRAWN":
                                launch_keep=grant["digest"]
                                generation_status="NATIVE_LAUNCH_RETAINED"
                                if launch["state"]=="CONSUMED":
                                    from drlink_frpc_supervisor import read_installed_rollback_child_observation
                                    from frp_frontend import sign_agent_rollback_child_observation
                                    observation=read_installed_rollback_child_observation(invocation)
                                    if observation is not None and observation["grant_digest"]==grant["digest"]:
                                        child_receipt=sign_agent_rollback_child_observation(plane,generation,grant,
                                            observation,root=root)
                                        confirmed=report_agent_lifecycle_on_server(root=root,state="connected",
                                            port_rollback_child_receipt=child_receipt)
                                        if confirmed.get("port_web_rollback_child_receipt")!=child_receipt:
                                            raise ValueError("rollback child receipt not confirmed")
                                        generation_status="NATIVE_CHILD_OBSERVED"
            except (ValueError,OSError,RuntimeError,ControlPlaneError,MgmtSyncError,LockTimeout):
                launch_keep=None
                generation_status="GENERATION_PENDING"
                logging.getLogger(__name__).warning("Port rollback generation staging pending; runtime unchanged")
        restart=(heartbeat or {}).get("port_web_rollback_restart")
        if restart is not None:
            restart_grant=(heartbeat or {}).get("port_web_rollback_restart_grant")
            try:
                from frp_frontend import store_agent_rollback_restart_observation
                from drlink_mgmt_sync import report_agent_lifecycle_on_server
                ack=store_agent_rollback_restart_observation(plane,restart,root=root,
                    observed_epoch=heartbeat.get("server_epoch"))
                if heartbeat.get("port_web_rollback_restart_ack")!=ack:
                    confirmed=report_agent_lifecycle_on_server(root=root,state="connected",port_rollback_restart_ack=ack)
                    if confirmed.get("port_web_rollback_restart_ack")!=ack:
                        raise ValueError("rollback restart observation not confirmed")
                generation_status="RESTART_REVIEW_OBSERVED_NOT_ACTIVE"
                authority=confirmed if heartbeat.get("port_web_rollback_restart_ack")!=ack else heartbeat
                grant=authority.get("port_web_rollback_restart_grant")
                restart_grant=grant
                if grant is not None:
                    from frp_frontend import store_agent_restart_registration
                    proof=store_agent_restart_registration(plane,restart,ack,grant,root=root,
                        observed_epoch=heartbeat.get("server_epoch"))
                    if authority.get("port_web_rollback_restart_proof")!=proof:
                        receipt=report_agent_lifecycle_on_server(root=root,state="connected",
                            port_rollback_restart_proof=proof)
                        if receipt.get("port_web_rollback_restart_proof")!=proof:
                            raise ValueError("restart registration proof not confirmed")
                    generation_status="RESTART_REGISTRATION_PREPARED_NOT_ACTIVE"
                    if (not root or str(root)=="/") and platform.system()=="Linux":
                        from drlink_v24_runtime import _supervised_invocation
                        from drlink_mcp_tls import _native_boot_id
                        from frp_frontend import retain_agent_restart_launch
                        invocation=_supervised_invocation(root)
                        if invocation:
                            launch=retain_agent_restart_launch(plane,restart,grant,proof,
                                invocation=invocation,boot_id=_native_boot_id(),root=root)
                            if launch["state"]!="WITHDRAWN":
                                launch_keep=grant["digest"]
                                generation_status="RESTART_NATIVE_LAUNCH_RETAINED_NOT_ACTIVE"
                                if launch["state"]=="CONSUMED":
                                    from drlink_frpc_supervisor import read_installed_rollback_child_observation
                                    from frp_frontend import sign_agent_restart_child
                                    observation=read_installed_rollback_child_observation(invocation)
                                    if observation is not None and observation["grant_digest"]==grant["digest"]:
                                        child=sign_agent_restart_child(plane,restart,grant,observation,root=root)
                                        receipt=report_agent_lifecycle_on_server(root=root,state="connected",
                                            port_rollback_restart_child=child)
                                        if receipt.get("port_web_rollback_restart_child")==child:
                                            generation_status="RESTART_NATIVE_CHILD_OBSERVED_NOT_ACTIVE"
                                        elif receipt.get("port_web_rollback_restart_continuation_superseded",{}).get("kind")=="CHILD":
                                            from frp_frontend import retain_agent_restart_continuation
                                            successor=receipt["port_web_rollback_restart_continuation"]
                                            retain_agent_restart_continuation(plane,successor["request"],successor["lease"],
                                                observation,root=root,observed_epoch=heartbeat.get("server_epoch"))
                                            generation_status="RESTART_CONTINUATION_RETAINED_NOT_ACTIVE"
                                        else:
                                            raise ValueError("restart child receipt not confirmed")
            except (ValueError,OSError,RuntimeError,ControlPlaneError,MgmtSyncError,LockTimeout,KeyError,TypeError):
                generation_status=("RESTART_REGISTRATION_PENDING_NOT_ACTIVE" if restart_grant is not None
                    else "GENERATION_PENDING")
                launch_keep=None
                logging.getLogger(__name__).warning("Port rollback restart review pending; candidate fenced")
        continuation=(heartbeat or {}).get("port_web_rollback_restart_continuation")
        if continuation is not None:
            try:
                if restart is not None or not (not root or str(root)=="/") or platform.system()!="Linux":
                    raise ValueError("restart continuation requires exclusive installed owner")
                from drlink_v24_runtime import _supervised_invocation
                from drlink_frpc_supervisor import read_installed_rollback_child_observation
                from frp_frontend import retain_agent_restart_continuation,sign_agent_restart_continuation
                from drlink_mgmt_sync import report_agent_lifecycle_on_server
                request=continuation["request"];lease=continuation["lease"]
                invocation=_supervised_invocation(root)
                observation=read_installed_rollback_child_observation(invocation) if invocation else None
                if observation is None:
                    raise ValueError("restart continuation child unavailable")
                retain_agent_restart_continuation(plane,request,lease,observation,root=root,
                    observed_epoch=heartbeat.get("server_epoch"))
                launch_keep=lease["grant_digest"]
                generation_status="RESTART_CONTINUATION_RETAINED_NOT_ACTIVE"
                if observation.get("adoption_digest")==lease["digest"]:
                    receipt=sign_agent_restart_continuation(plane,lease,observation,root=root)
                    result=report_agent_lifecycle_on_server(root=root,state="connected",
                        port_rollback_restart_continuation_receipt=receipt)
                    if result.get("port_web_rollback_restart_continuation_receipt")==receipt:
                        generation_status="RESTART_CONTINUED_CHILD_OBSERVED_NOT_ACTIVE"
                    elif result.get("port_web_rollback_restart_continuation_superseded",{}).get("kind")=="CONTINUATION":
                        successor=result["port_web_rollback_restart_continuation"]
                        retain_agent_restart_continuation(plane,successor["request"],successor["lease"],
                            observation,root=root,observed_epoch=heartbeat.get("server_epoch"))
                        generation_status="RESTART_CONTINUATION_RETAINED_NOT_ACTIVE"
                    else:
                        raise ValueError("restart continuation receipt not confirmed")
            except (ValueError,OSError,RuntimeError,ControlPlaneError,MgmtSyncError,LockTimeout,KeyError,TypeError):
                generation_status="RESTART_CONTINUATION_PENDING_NOT_ACTIVE"
                launch_keep=None
                logging.getLogger(__name__).warning("Port restart continuation unavailable; candidate fenced")
        if (not root or str(root)=="/") and platform.system()=="Linux":
            from frp_frontend import withdraw_agent_rollback_launches
            withdraw_agent_rollback_launches(plane,keep=launch_keep)
        retirement=(heartbeat or {}).get("port_web_retirement_intent")
        retirement_status=None
        if retirement is not None:
            from frp_frontend import store_agent_port_web_retirement_intent
            from drlink_mgmt_sync import report_agent_lifecycle_on_server, MgmtSyncError
            from drlink_control_db import ControlPlaneError
            try:
                ack=store_agent_port_web_retirement_intent(plane,retirement,root=root)
                authority=heartbeat
                if (heartbeat or {}).get("port_web_retirement_ack")!=ack:
                    authority=report_agent_lifecycle_on_server(root=root,state="connected",port_retirement_ack=ack)
                    if authority.get("port_web_retirement_ack")!=ack:
                        raise ValueError("Port retirement delivery receipt unconfirmed")
                retirement_status="INTENT_STORED"
                grant=authority.get("port_web_retirement_execute")
                prior_result=authority.get("port_web_retirement_result")
                if grant is None and prior_result is not None:
                    from frp_frontend import agent_port_web_executions,_validate_port_web_agent_absence
                    armed=agent_port_web_executions(plane.conn).get(retirement["name"].casefold())
                    if armed is not None and armed["intent"]==retirement:
                        _validate_port_web_agent_absence(prior_result,retirement)
                        retirement_status="AGENT_ABSENCE_REPORTED"
                if grant is not None:
                    if authority.get("port_web_retirement_intent")!=retirement:
                        raise ValueError("Port retirement execution response changed")
                    from drlink_v24_runtime import execute_agent_port_web_retirement
                    retirement_status="EXECUTION_PENDING"
                    receipt=execute_agent_port_web_retirement(plane,retirement,grant,root=root)
                    response=report_agent_lifecycle_on_server(root=root,state="connected",
                                                              port_retirement_result=receipt)
                    if response.get("port_web_retirement_result")!=receipt:
                        raise ValueError("Agent Port absence receipt unconfirmed")
                    retirement_status="AGENT_PROXY_ABSENT"
            except (ValueError,OSError,ControlPlaneError,MgmtSyncError):
                # Optional delivery uncertainty must not tear down healthy Web
                # transport or imply that the old proxy is already absent.
                if retirement_status!="EXECUTION_PENDING":
                    retirement_status="DELIVERY_PENDING"
                logging.getLogger(__name__).warning("Port retirement pending; retained restrictions unchanged")
        # An additive hint avoids probing legacy Servers on every heartbeat.
        # It is not reservation authority: a fresh signed v3 review is still
        # required before any local private material or remote write.
        def relay_hint(result):
            if released and isinstance(result,dict):
                result={**result,"port_web_release_adopted":released}
            if retirement_status is not None and isinstance(result,dict):
                result={**result,"port_web_retirement_state":retirement_status}
            if rollback_status is not None and isinstance(result,dict):
                result={**result,"port_web_rollback_state":rollback_status}
            if generation_status is not None and isinstance(result,dict):
                result={**result,"port_web_rollback_generation_state":generation_status}
            if ((heartbeat or {}).get("web_relay_review_v3") is True
                    and isinstance(result,dict)):
                hint={**result,"web_relay_review_v3":True}
                if heartbeat.get("web_relay_renew_v1") is True:
                    hint["web_relay_renew_v1"]=True
                    if heartbeat.get("web_relay_promotion_v4") is True:
                        hint["web_relay_promotion_v4"]=True
                    if heartbeat.get("web_relay_certificate_v5") is True:
                        hint["web_relay_certificate_v5"]=True
                    if heartbeat.get("web_relay_port_finalization_v6") is True:
                        hint["web_relay_port_finalization_v6"]=True
                    if heartbeat.get("web_relay_rollback_publication_v7") is True:
                        hint["web_relay_rollback_publication_v7"]=True
                return hint
            return result

        requests = (heartbeat or {}).get("remote_service_requests") or []
        if requests:
            from drlink_v24 import apply_managed_remote_service_requests
            return relay_hint(apply_managed_remote_service_requests(plane, requests, root=root))
        local_reconciliation_needed = reconciliation_needed(plane)
        local_verification_retry = (
            not local_reconciliation_needed
            and (local_verification_retry_needed(plane)
                 or current_runtime_verification_lost(plane, root))
        )
        if (not server_requests_reconciliation and not local_reconciliation_needed
                and not local_verification_retry and not reconnect_sync):
            return relay_hint({"status": "HEARTBEAT", "updated": 0})
        # A verification retry must not replay unchanged desired
        # services or replace a currently verified FRP generation. The signed
        # no-op path checks the current Agent runtime and every Server ACK;
        # missing ownership or an actual local pending change executes normal
        # full reconciliation with its original concurrency/rollback guards.
        if ((server_requests_reconciliation or local_verification_retry)
                and not local_reconciliation_needed and not reconnect_sync):
            return relay_hint(synchronize_agent_remote_services(
                plane, root=root, force_runtime=False,
                server_verification_only=True,
            ))
        # Reconnect after a lost heartbeat: the Server catalog may have changed
        # meanwhile, so run the normal full reconciliation exactly once.
        result = synchronize_agent_remote_services(plane, root=root, force_runtime=False)
        if reconnect_sync and str((result or {}).get("status") or "").upper() != "OFFLINE":
            _reconnect_sync_pending = False
        return relay_hint(result)
    finally:
        plane.close()

def worker(root: Optional[str] = None) -> int:
    from drlink_mgmt_sync import agent_management_transport
    with agent_management_transport():
        relay=_normal_installed_managed_relay(root)
        if relay is None:
            return _worker_loop(root)
        return _worker_loop(root,relay=relay)


def _relay_lock(path):
    from frp_control_locks import ExclusiveFileLock
    if os.path.lexists(path) and (path.is_symlink() or not path.is_file()):
        raise ValueError('private Relay lock path invalid')
    return ExclusiveFileLock(path,timeout=0)


def _relay_state_path(agent):
    from drlink_v24_runtime import _client_state_path
    state = _client_state_path(str(agent.root))
    if getattr(agent,'installed',False) is True and state != Path('/etc/frp/client-state.json'):
        raise ValueError('installed private Relay requires canonical Linux Agent state')
    if (state.parent.resolve(strict=True) != state.parent
            or agent.root not in state.parent.parents):
        raise ValueError('private Relay Agent state outside isolated root')
    return state


def _relay_pending(state):
    return any(os.path.lexists(state.with_name(name))
               for name in ('apply-pending.json','enroll-pending.json'))


def _store_relay_receipt(base,value,*,initial=False,marker=None):
    from frp_control_locks import fsync_dir
    if marker not in (None,'managed-attempt.json','relay-local-stopped.json','relay-retired.json',
                      'relay-replacement-intent.json','relay-replacement-receipt.json',
                      'relay-replacement-cancelled.json','relay-replacement-started.json',
                      'relay-replacement-local-stopped.json','relay-replacement-parent.json',
                      'relay-promotion-intent.json','relay-promotion-confirmed.json',
                      'relay-promotion-settled.json','relay-promotion-adopted.json'):
        raise ValueError('invalid private Relay receipt marker')
    path=base/(marker or ('relay-attempt.json' if initial else 'relay-receipt.json'))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as stream:
        json.dump(value,stream,sort_keys=True,separators=(',',':'))
        stream.flush()
        os.fsync(stream.fileno())
    if not fsync_dir(base):
        raise ValueError('private Relay attempt durability unavailable')


def _review_relay_start(agent,epoch,digest,*,managed=False,managed_attempt=None):
    import drlink_mgmt_sync as mgmt
    options={'managed':True} if managed else {}
    if managed_attempt is not None:
        options['fenced']=True
    receipt=mgmt.request_private_web_relay_review(root=str(agent.root),**options)
    if (managed_attempt is not None and receipt.get('managed_next_sequence')!=managed_attempt['sequence']
            or managed and receipt.get('managed_lifecycle') is not True
            or receipt['state']!='REVIEWED_INTENT' or receipt['server_epoch']!=epoch
            or receipt['plan_digest']!=digest or load_lifecycle_intent(str(agent.root))!='running'):
        raise ValueError('explicit private Relay plan is not current')
    _store_relay_receipt(agent.workspace,receipt,initial=True)


class SharedPrivateRelaySession:
    """One explicitly selected lease in the ordinary Agent worker.

    The Server owns live route authority; the Agent never infers authority
    from a cached projection. Only short operations take existing writer
    barriers. The separate owner lock excludes another local Relay owner,
    not ordinary synchronization or maintenance.
    """
    def __init__(self,agent,*,epoch,digest,managed=False,managed_attempt=None,renewable=False):
        self.agent=agent
        self.state=_relay_state_path(agent)
        self.epoch=epoch
        self.digest=digest
        self.lease=None
        self.finished=False
        self.attempted=False
        self.release_owner=None
        self.managed=managed
        self.managed_attempt=managed_attempt
        self.renewable=renewable
        self.reserve_started=False
        self.local_stopped=False
        self.revocation_confirmed=False
        self.successor_agent=None
        self.successor_lease=None
        self.successor_local_stopped=False
        self.successor_stop_required=False
        self.promotion_requested=False
        self.promotion_confirmation=None
        self.certificate_supported=False
        self.effective_plan_digest=digest
        self._certificate_attempts={}
        self._certificate_pending=False
        self._certificate_selection=None
        self._next_certificate_review=0
        self.port_finalization_supported=False
        self._port_finalization_attempts={}
        self._next_port_finalization_review=0
        self._port_finalization_selection=None
        self.rollback_publication_supported=False
        self._rollback_publication_attempts={}
        self._next_rollback_publication_review=0
        self._rollback_publication_selection=None

    def observe_rollback_publication(self):
        """One consent per explicitly selected exact rollback review.

        Adopt only the exact previously attempted committed candidate from
        authenticated status. Preserve the original signed wire identity.
        """
        import drlink_mgmt_sync as mgmt
        from frp_frontend import _web_ingress_digest
        if (not self.rollback_publication_supported or not self.managed or not self.renewable
                or self.finished or self.lease is None or self.promotion_requested
                or self.successor_agent is not None or self._certificate_pending
                or os.path.lexists(self.agent.workspace/"relay-replacement-intent.json")
                or time.monotonic()<self._next_rollback_publication_review):
            return
        self._next_rollback_publication_review=time.monotonic()+30
        try:
            status=mgmt.request_private_rollback_publication(root=str(self.agent.root),lease=self.lease)
        except mgmt.MgmtSyncError:
            return
        if status["original_plan_digest"]!=self.digest:
            raise ValueError("rollback publication original wire plan changed")
        effective=status["effective_plan_digest"]
        committed=status.get("committed")
        if effective!=self.effective_plan_digest:
            if (committed is None or self._rollback_publication_selection is not None
                    or committed["prior_plan_digest"]!=self.effective_plan_digest
                    or committed["successor_plan_digest"]!=effective
                    or self._rollback_publication_attempts.get(_web_ingress_digest(committed))!=committed):
                raise ValueError("rollback publication consent cannot change serving plan without adoption")
            self._rollback_publication_selection={k:status[k] for k in (
                "original_plan_digest","effective_plan_digest","committed")}
            self.effective_plan_digest=effective
        elif committed is not None and self._rollback_publication_selection is None:
            raise ValueError("rollback publication committed selection was not adopted")
        elif self._rollback_publication_selection is not None and (
                committed!=self._rollback_publication_selection["committed"]):
            raise ValueError("rollback publication committed selection changed")
        candidate=status["candidate"]
        if self._rollback_publication_selection is not None and candidate is not None:
            raise ValueError("rollback publication requires lease rollover")
        if candidate is None:
            return
        key=_web_ingress_digest(candidate)
        if key in self._rollback_publication_attempts or len(self._rollback_publication_attempts)>=16:
            return
        self._rollback_publication_attempts[key]=dict(candidate)
        try:
            mgmt.request_private_rollback_publication(root=str(self.agent.root),lease=self.lease,candidate=candidate)
        except mgmt.MgmtSyncError:
            return

    def observe_port_finalization(self):
        """Live managed owner consents once per exact detached review.

        A lost response consumes the attempt; only a new reviewed candidate
        can receive another consent. Adopt only an exact signed committed
        observation after our own attempt, preserving original wire identity.
        """
        import drlink_mgmt_sync as mgmt
        from frp_frontend import _web_ingress_digest
        if (self._rollback_publication_selection is not None
                or not self.port_finalization_supported or not self.managed or not self.renewable
                or self.finished or self.lease is None or self.promotion_requested
                or self.successor_agent is not None
                or os.path.lexists(self.agent.workspace/"relay-replacement-intent.json")
                or self._certificate_pending or time.monotonic()<self._next_port_finalization_review):
            return
        self._next_port_finalization_review=time.monotonic()+30
        try:
            status=mgmt.request_private_port_finalization(root=str(self.agent.root),lease=self.lease)
        except mgmt.MgmtSyncError:
            return
        if status["original_plan_digest"]!=self.digest:
            raise ValueError("Port finalization original plan changed")
        effective=status["effective_plan_digest"]
        committed=status.get("committed")
        if effective!=self.effective_plan_digest:
            if (committed is None or self._port_finalization_selection is not None
                    or committed["prior_plan_digest"]!=self.effective_plan_digest
                    or committed["successor_plan_digest"]!=effective
                    or self._port_finalization_attempts.get(_web_ingress_digest(committed))!=committed):
                raise ValueError("Port finalization status changed the live plan without adoption")
            self._port_finalization_selection={k:status[k] for k in (
                "original_plan_digest","effective_plan_digest","committed")}
            self.effective_plan_digest=effective
        elif self._port_finalization_selection is not None and (
                committed!=self._port_finalization_selection["committed"]):
            raise ValueError("Port finalization committed selection changed")
        candidate=status["candidate"]
        if candidate is None:
            return
        key=_web_ingress_digest(candidate)
        if key in self._port_finalization_attempts or len(self._port_finalization_attempts)>=16:
            return
        self._port_finalization_attempts[key]=dict(candidate)
        try:
            mgmt.request_private_port_finalization(root=str(self.agent.root),lease=self.lease,candidate=candidate)
        except mgmt.MgmtSyncError:
            return

    def observe_certificate_successor(self):
        """One consent per exact candidate, including ambiguous delivery.

        Original attempt digest is never rewritten. A newly observed
        effective plan is only accepted after our own exact consent attempt.
        Cold recovery still uses the original signed attempt and lease.
        """
        import drlink_mgmt_sync as mgmt
        from frp_frontend import _web_ingress_digest
        if (self._rollback_publication_selection is not None or self._port_finalization_selection is not None or not self.certificate_supported or not self.managed or not self.renewable
                or self.finished or self.lease is None or self.promotion_requested
                or self.successor_agent is not None
                or os.path.lexists(self.agent.workspace/'relay-replacement-intent.json')
                or time.monotonic()<self._next_certificate_review):
            return
        self._next_certificate_review=time.monotonic()+30
        try:
            status=mgmt.request_private_web_certificate_successor(root=str(self.agent.root),lease=self.lease)
        except mgmt.MgmtSyncError:
            return  # ordinary live authority is checked independently
        if status['original_plan_digest']!=self.digest:
            raise ValueError('certificate status original attempt changed')
        effective=status['effective_plan_digest']
        committed=status['committed']
        if effective!=self.effective_plan_digest:
            if committed is None or self._certificate_attempts.get(_web_ingress_digest(committed))!=committed:
                raise ValueError('certificate successor not consented by live Agent')
            self.effective_plan_digest=effective
            self._certificate_selection={k:status[k] for k in (
                'original_plan_digest','effective_plan_digest','committed')}
        candidate=status['candidate']
        self._certificate_pending=candidate is not None
        if candidate is None:
            return
        key=_web_ingress_digest(candidate)
        if key in self._certificate_attempts or len(self._certificate_attempts)>=16:
            return
        # Consume before transmission: a lost response is not a retry grant.
        self._certificate_attempts[key]=dict(candidate)
        try:
            mgmt.request_private_web_certificate_successor(root=str(self.agent.root),lease=self.lease,candidate=candidate)
        except mgmt.MgmtSyncError:
            return

    def _unstarted_successor_receipt(self):
        """Read the exact acknowledged reservation, never a consumed material attempt."""
        import re
        base=self.agent.workspace
        if (not self.managed or not self.renewable or self.finished or self.promotion_requested
                or self.lease is None or self.managed_attempt is None or self.successor_agent is not None
                or self.successor_local_stopped or self.successor_stop_required
                or any(os.path.lexists(base/name) for name in (
                    'relay-replacement-started.json','relay-replacement-local-stopped.json',
                    'relay-replacement-cancelled.json','relay-promotion-intent.json',
                    'relay-promotion-confirmed.json','relay-promotion-settled.json'))):
            raise ValueError('managed Relay successor child unavailable')
        intent=_managed_receipt(base/'relay-replacement-intent.json')
        lease=_managed_receipt(base/'relay-replacement-receipt.json')
        link=_validate_relay_replacement_intent(intent,self.lease,self.epoch,self.digest,self.managed_attempt)
        now=time.time()
        if (intent['plan_digest']!=self.effective_plan_digest
                or intent.get('certificate_selection')!=self._certificate_selection
                or intent.get('port_finalization_selection')!=self._port_finalization_selection
                or lease.get('replacement')!=link or lease.get('state')!='NOT_ACTIVE'
                or lease.get('owner_id')!=self.lease['owner_id'] or lease.get('server_epoch')!=self.epoch
                or not isinstance(lease.get('lease_id'),str) or not re.fullmatch(r'[0-9a-f]{32}',lease['lease_id'])
                or not isinstance(lease.get('scope_digest'),str) or not re.fullmatch(r'[0-9a-f]{64}',lease['scope_digest'])
                or lease['lease_id']==self.lease['lease_id'] or lease['scope_digest']==self.lease['scope_digest']
                or type(lease.get('renew_until')) is not int or type(lease.get('expires_at')) is not int
                or not now<lease['renew_until']<lease['expires_at']):
            raise ValueError('managed Relay successor reservation changed or expired')
        return intent,lease,link

    def reserve_successor(self):
        """Prepare one successor reservation under the current live owner.

        No child, material acquisition or automatic replacement. Keep the
        signed attempt intent before any potentially ambiguous write.
        """
        import secrets
        import drlink_mgmt_sync as mgmt
        from frp_frontend import _validate_web_relay_replacement
        base=self.agent.workspace
        if (self._certificate_pending
                or not self.managed or not self.renewable or self.finished or self.promotion_requested
                or not self.reserve_started or self.lease is None
                or self.managed_attempt is None
                or any(os.path.lexists(base/name) for name in (
                    'relay-replacement-intent.json','relay-replacement-receipt.json',
                    'relay-replacement-started.json','relay-replacement-local-stopped.json',
                    'relay-replacement-cancelled.json','relay-promotion-intent.json'))):
            raise ValueError('managed Relay successor unavailable')
        with ExitStack() as locks:
            for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                locks.enter_context(_relay_lock(self.state.with_name(name)))
            if (_relay_pending(self.state) or load_lifecycle_intent(str(self.agent.root))!='running'
                    or self.agent.reconcile()['state']!='CHILD_STARTED'):
                raise ValueError('managed Relay predecessor not current')
            status=mgmt.request_private_web_relay_lease_action(root=str(self.agent.root),
                lease=self.lease,action='status',observe_ingress=True)
            review=mgmt.request_private_web_relay_review(root=str(self.agent.root),managed=True,fenced=True)
            prior={k:self.lease[k] for k in ('lease_id','owner_id','server_epoch','scope_digest','expires_at')}
            if (status.get('ingress_state')!='INGRESS_READY' or status.get('authority_current') is not True
                    or any(status.get(k)!=v for k,v in prior.items())
                    or review.get('managed_lifecycle') is not True or review['state']!='RETIRE_REQUIRED'
                    or review['retained_lease']!=prior or review['server_epoch']!=self.epoch
                    or review['plan_digest']!=self.effective_plan_digest):
                raise ValueError('managed Relay predecessor review changed')
            link=_validate_web_relay_replacement({
                'predecessor_lease_id':prior['lease_id'],'predecessor_scope_digest':prior['scope_digest'],
                'predecessor_attempt':self.managed_attempt,
                'attempt':{'attempt_id':secrets.token_hex(16),'sequence':review['managed_next_sequence']}})
            intent={'state':'REPLACEMENT_ATTEMPT','owner_id':prior['owner_id'],'server_epoch':self.epoch,
                    'plan_digest':self.effective_plan_digest,'replacement':link}
            if self._certificate_selection is not None:
                intent['certificate_selection']=self._certificate_selection
            if self._port_finalization_selection is not None:
                intent['port_finalization_selection']=self._port_finalization_selection
            _validate_relay_replacement_intent(intent,self.lease,self.epoch,self.digest,self.managed_attempt)
            _store_relay_receipt(base,intent,marker='relay-replacement-intent.json')
            lease=mgmt.request_private_web_relay_reservation(root=str(self.agent.root),
                server_epoch=self.epoch,plan_digest=intent['plan_digest'],managed_attempt=link['attempt'],
                renewable=True,replacement=link)
            _store_relay_receipt(base,lease,marker='relay-replacement-receipt.json')
            return lease

    def start_reserved_successor(self,candidate):
        """Start the single reserved candidate under the existing live owner.

        This is an explicit internal lifecycle step. The normal worker does
        not select or auto-start it. A different child/workspace is mandatory;
        persist consumed intent before the one-shot material request. Neither
        a failed request nor a candidate child can retire the serving Agent.
        """
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        base=self.agent.workspace
        if (not self.managed or not self.renewable or self.finished
                or self.lease is None or self.managed_attempt is None
                or self.successor_agent is not None
                or os.path.lexists(base/'relay-replacement-started.json')
                or type(candidate) is not PrivateWebRelayAgent or candidate is self.agent
                or candidate.root!=self.agent.root
                or candidate.binary!=self.agent.binary
                or candidate.installed!=self.agent.installed
                or candidate.workspace.parent!=base.parent or candidate.workspace==base):
            raise ValueError('managed Relay successor child unavailable')
        with ExitStack() as locks:
            for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                locks.enter_context(_relay_lock(self.state.with_name(name)))
            if (_relay_pending(self.state) or load_lifecycle_intent(str(self.agent.root))!='running'
                    or self.agent.reconcile()['state']!='CHILD_STARTED'):
                raise ValueError('managed Relay predecessor not current')
            intent,lease,link=self._unstarted_successor_receipt()
            if (candidate.workspace.name!='attempt-'+link['attempt']['attempt_id']
                    or candidate._attempted or candidate._retired
                    or any(candidate.workspace.iterdir())):
                raise ValueError('managed Relay successor workspace changed')
            # A cold owner sees a second identified attempt (and refuses to
            # resume either without explicit recovery). Never infer child
            # absence from an empty marker or from a lost response.
            _store_relay_receipt(candidate.workspace,{'state':'ATTEMPT','server_epoch':self.epoch,
                'plan_digest':intent['plan_digest'],'managed_attempt':link['attempt']},marker='managed-attempt.json')
            _store_relay_receipt(candidate.workspace,{'state':'REPLACEMENT_PARENT',
                'replacement':link,'lease_id':lease['lease_id']},marker='relay-replacement-parent.json')
            _store_relay_receipt(candidate.workspace,lease)
            _store_relay_receipt(base,{'state':'MATERIAL_ATTEMPT','replacement':link,
                'lease_id':lease['lease_id'],'scope_digest':lease['scope_digest'],
                'workspace':candidate.workspace.name},marker='relay-replacement-started.json')
            self.successor_agent=candidate
            self.successor_lease=lease
            try:
                result=candidate.start(lease)
                if result!={'lease_id':lease['lease_id'],'state':'CHILD_STARTED','activation':'NOT_ACTIVE'}:
                    raise ValueError('managed Relay successor child receipt changed')
                return result
            except BaseException:
                self._stop_successor_child()
                raise

    def _stop_successor_child(self):
        """Stop only the owned candidate and persist its independent receipt."""
        if self.successor_agent is None or self.successor_local_stopped:
            return
        self.successor_stop_required=True
        candidate=self.successor_agent
        lease=self.successor_lease
        result=candidate.stop()
        if (result!={'lease_id':lease['lease_id'],'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}
                or candidate._process is not None or candidate._directory is not None):
            raise ValueError('managed Relay successor local teardown unconfirmed')
        receipt={'state':'LOCAL_STOPPED','lease_id':lease['lease_id'],
                 'replacement':lease['replacement']}
        marker='relay-replacement-local-stopped.json'
        path=self.agent.workspace/marker
        if os.path.lexists(path):
            if _managed_receipt(path)!=receipt:
                raise ValueError('managed Relay successor stop receipt changed')
            from frp_control_locks import fsync_dir
            if not fsync_dir(self.agent.workspace):
                raise ValueError('managed Relay successor stop durability unavailable')
        else:
            _store_relay_receipt(self.agent.workspace,receipt,marker=marker)
        self.successor_local_stopped=True
        self.successor_stop_required=False

    def _observe_promotion(self,*,promote=False):
        candidate=self.successor_agent
        lease=self.successor_lease
        if (not self.promotion_requested or candidate is None or lease is None
                or self.successor_local_stopped or self.finished):
            raise ValueError('managed Relay promotion ownership unavailable')
        # Do not retry the mutation. Local deadlines bound the uncertain
        # pair even if the Server cannot be reached.
        if not candidate.local_current():
            raise ValueError('managed Relay successor local deadline expired')
        receipt=candidate.observe_serving_promotion(promote=promote)
        if receipt['promotion_state']=='UNVERIFIED':
            if receipt['phase']!='RESERVED' or not self.agent.local_current():
                raise ValueError('managed Relay uncertain promotion retired or expired')
            return {'state':'PROMOTION_PENDING','activation':'NOT_ACTIVE'}
        confirmation={'lease_id':lease['lease_id'],'replacement':lease['replacement'],
            'selection_digest':receipt['selection_digest'],'ready_routes':receipt['ready_routes']}
        intended=_managed_receipt(self.agent.workspace/'relay-promotion-intent.json')
        if intended!={'lease_id':lease['lease_id'],'replacement':lease['replacement'],
                      'ready_routes':confirmation['ready_routes']}:
            raise ValueError('managed Relay promotion route set changed')
        if self.promotion_confirmation is not None and confirmation!=self.promotion_confirmation:
            raise ValueError('managed Relay promotion receipt changed')
        base=self.agent.workspace
        marker='relay-promotion-confirmed.json'
        if self.promotion_confirmation is None:
            _store_relay_receipt(base,confirmation,marker=marker)
            self.promotion_confirmation=confirmation
        if receipt['promotion_state']!='SETTLED':
            # A local predecessor may not outlive its credential/deadline
            # merely because a Server drain is pending.
            if not self.agent.local_current():
                result=self.agent.stop()
                if (result.get('state')!='RETIRE_REQUIRED' or self.agent._process is not None
                        or self.agent._directory is not None):
                    raise ValueError('managed Relay expired predecessor stop unconfirmed')
            return {'state':'PROMOTION_DRAINING','activation':'NOT_ACTIVE'}
        # Validate the new attempt before writing settled retirement markers.
        successor_intent=_managed_receipt(candidate.workspace/'managed-attempt.json')
        if successor_intent!={'state':'ATTEMPT','server_epoch':self.epoch,
                'plan_digest':self.effective_plan_digest,'managed_attempt':lease['replacement']['attempt']}:
            raise ValueError('managed Relay settled successor plan changed')
        # The signed live selection is settled only after the Server proved
        # its predecessor's independent retirement. Stop the exact local
        # predecessor, not the still-serving candidate.
        old=self.agent
        result=old.stop()
        if (result!={'lease_id':self.lease['lease_id'],'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}
                or old._process is not None or old._directory is not None
                or not candidate.local_current()):
            raise ValueError('managed Relay predecessor local retirement unconfirmed')
        settled={**confirmation,'predecessor_lease_id':self.lease['lease_id']}
        _store_relay_receipt(base,settled,marker='relay-promotion-settled.json')
        _store_relay_receipt(candidate.workspace,settled,marker='relay-promotion-adopted.json')
        _record_managed_relay_retirement(base,self.lease['lease_id'])
        # The successor is a new signed attempt. Preserve the parent's
        # original digest in its durable history and adopt only the exact
        # newly reserved plan after the existing settled proof.
        self.digest=successor_intent['plan_digest']
        self._certificate_selection=None
        self._certificate_attempts.clear()
        self._port_finalization_attempts.clear()
        self._next_port_finalization_review=0
        self._port_finalization_selection=None
        self._certificate_pending=False
        self._next_certificate_review=0
        self.agent=candidate
        self.lease=dict(candidate._lease_receipt)
        self.managed_attempt=lease['replacement']['attempt']
        self.successor_agent=None
        self.successor_lease=None
        self.successor_local_stopped=False
        self.successor_stop_required=False
        self.promotion_requested=False
        self.promotion_confirmation=None
        return {'state':'PROMOTION_SETTLED','activation':'NOT_ACTIVE'}

    def promote_reserved_successor(self):
        """One explicit mutation after exact preparation; reconcile by status only."""
        import drlink_mgmt_sync as mgmt
        if (not self.managed or not self.renewable or self.finished
                or self.promotion_requested or self.successor_agent is None
                or self.successor_local_stopped or self.successor_stop_required):
            raise ValueError('managed Relay promotion unavailable')
        candidate=self.successor_agent
        lease=self.successor_lease
        with ExitStack() as locks:
            for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                locks.enter_context(_relay_lock(self.state.with_name(name)))
            if (_relay_pending(self.state) or load_lifecycle_intent(str(self.agent.root))!='running'
                    or self.agent.reconcile()['state']!='CHILD_STARTED'
                    or not candidate.local_current()):
                raise ValueError('managed Relay promotion pair unavailable')
            status=mgmt.request_private_web_relay_lease_action(root=str(self.agent.root),
                lease=lease,action='status',observe_preparation=True)
            if (status['preparation_state']!='PREPARED' or not status['preparation_current']
                    or not status['ready_routes']):
                raise ValueError('managed Relay successor is not prepared')
            marker={'lease_id':lease['lease_id'],'replacement':lease['replacement'],
                    'ready_routes':status['ready_routes']}
            _store_relay_receipt(self.agent.workspace,marker,marker='relay-promotion-intent.json')
            self.promotion_requested=True
            try:
                return self._observe_promotion(promote=True)
            except mgmt.MgmtSyncError:
                # Unknown outcome: the durable marker consumes the write.
                # Never replay it or fall back to candidate preparation.
                return {'state':'PROMOTION_PENDING','activation':'NOT_ACTIVE'}

    def reconcile_promoted_successor(self):
        """Reobserve under the same local maintenance/synchronization fence."""
        with ExitStack() as locks:
            for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                locks.enter_context(_relay_lock(self.state.with_name(name)))
            if (_relay_pending(self.state) or load_lifecycle_intent(str(self.agent.root))!='running'):
                raise ValueError('managed Relay promotion observation unavailable')
            return self._reconcile_promoted_successor_locked()

    def _reconcile_promoted_successor_locked(self):
        """Read-only outcome reconciliation; never send a second promote."""
        import drlink_mgmt_sync as mgmt
        if not self.promotion_requested or self.successor_agent is None:
            raise ValueError('managed Relay promotion not attempted')
        try:
            return self._observe_promotion()
        except mgmt.MgmtSyncError:
            if (not self.successor_agent.local_current()
                    or self.promotion_confirmation is None and not self.agent.local_current()):
                raise ValueError('managed Relay uncertain promotion deadline expired') from None
            if not self.agent.local_current():
                result=self.agent.stop()
                if (result.get('state')!='RETIRE_REQUIRED' or self.agent._process is not None
                        or self.agent._directory is not None):
                    raise ValueError('managed Relay expired predecessor stop unconfirmed')
            return {'state':'PROMOTION_PENDING','activation':'NOT_ACTIVE'}

    def reconcile_successor(self):
        """Observe the owned child without promoting it or renewing its lease."""
        if self.promotion_requested:
            return self.reconcile_promoted_successor()
        if self.successor_agent is None or self.successor_local_stopped or self.finished:
            raise ValueError('managed Relay successor child unavailable')
        if self.successor_stop_required:
            self._stop_successor_child()
            return {'lease_id':self.successor_lease['lease_id'],
                    'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}
        result=self.successor_agent.reconcile()
        if result['state']!='CHILD_STARTED':
            self._stop_successor_child()
        return result

    def retire(self):
        # Stop the exact child before asking the Server to retire its lease.
        # An ambiguous reserve never authorizes another attempt.
        if self.finished:
            return
        # A live candidate is separately owned; never release the shared
        # Agent owner lock while its child/material may still exist.
        self._stop_successor_child()
        self.finished=True
        stopped=False
        try:
            self.agent.stop()
            stopped=True
            self.local_stopped=True
            if self.managed:
                # This receipt is written only by the owner that stopped the
                # exact child and verified material cleanup. A cold process
                # must never reconstruct this assertion from a PID or age; see
                # adopt_ended_relay_attempts() for what it has to prove.
                _store_relay_receipt(self.agent.workspace,
                    {'state':'LOCAL_STOPPED','reserve_started':self.reserve_started,
                     'lease_id':self.lease.get('lease_id') if self.lease else None},
                    marker='relay-local-stopped.json')
        finally:
            try:
                if self.lease is not None:
                    import drlink_mgmt_sync as mgmt
                    successor_clear=False
                    try:
                        successor_clear=_cancel_unissued_relay_successor(
                            str(self.agent.root),self.agent.workspace,self.lease,
                            self.epoch,self.digest,self.managed_attempt)
                    finally:
                        mgmt.request_private_web_relay_lease_action(
                            root=str(self.agent.root),lease=self.lease,action='revoke')
                    if successor_clear and self.successor_agent is not None:
                        _complete_stopped_relay_successor(self.agent.workspace,self.successor_agent.workspace)
                    self.revocation_confirmed=successor_clear
            finally:
                # Retained Server leases can be explicitly retired after
                # local exit, even while the ordinary worker continues.
                if stopped and self.release_owner is not None:
                    self.release_owner()
                    self.release_owner=None

    def tick(self,*,stopping=lambda:False):
        if self.finished:
            return
        from frp_control_locks import LockTimeout
        import drlink_mgmt_sync as mgmt
        try:
            with ExitStack() as locks:
                for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                    locks.enter_context(_relay_lock(self.state.with_name(name)))
                if (stopping() or _relay_pending(self.state)
                        or load_lifecycle_intent(str(self.agent.root))!='running'):
                    self.retire()
                    return
                if not self.attempted:
                    self.attempted=True
                    _review_relay_start(self.agent,self.epoch,self.digest,managed=self.managed,managed_attempt=self.managed_attempt)
                    if stopping():
                        self.retire()
                        return
                    self.reserve_started=True
                    self.lease=mgmt.request_private_web_relay_reservation(
                        root=str(self.agent.root),server_epoch=self.epoch,plan_digest=self.digest,
                        **({'managed_attempt':self.managed_attempt} if self.managed_attempt is not None else {}),
                        **({'renewable':True} if self.renewable else {}))
                    _store_relay_receipt(self.agent.workspace,self.lease)
                    if stopping() or load_lifecycle_intent(str(self.agent.root))!='running':
                        self.retire()
                        return
                    self.agent.start(self.lease)
                if self.promotion_requested:
                    # Old authority becomes drain-only after commit. Do
                    # not run its ordinary serving reconciliation now.
                    self._reconcile_promoted_successor_locked()
                    return
                if self.agent.reconcile()['state']!='CHILD_STARTED':
                    self.retire()
                    return
                # A rollback may supersede a previously committed v5/v6
                # authority. Resolve our own pending v7 attempt before those
                # older status protocols can observe the new effective plan.
                if self._rollback_publication_attempts:
                    self.observe_rollback_publication()
                    self.observe_certificate_successor()
                    self.observe_port_finalization()
                else:
                    self.observe_certificate_successor()
                    self.observe_port_finalization()
                    self.observe_rollback_publication()
                if self.successor_agent is not None and not self.successor_local_stopped:
                    try:
                        self.reconcile_successor()
                    except Exception:
                        # Preserve the serving lane. The consumed successor
                        # remains explicitly owned until exact local stop.
                        # Subsequent ticks may retry only that local teardown,
                        # never the material request or candidate launch.
                        self.successor_stop_required=True
                        try:
                            self._stop_successor_child()
                        except Exception as exc:
                            # Retain the consumed successor and report unresolved
                            # cleanup; a subsequent tick may retry local stop only.
                            logging.getLogger(__name__).warning(
                                'Managed Relay successor stop unconfirmed: %s',type(exc).__name__)
        except LockTimeout:
            # Do not compete with a live writer, and never keep a child
            # running when a maintenance/synchronization boundary is busy.
            self.retire()
        except BaseException:
            self.retire()
            raise


class ManagedPrivateRelayLifecycle:
    """Opt-in installed owner: fresh signed review for every new lease.

    Never replay a write or reuse an attempt. A completed retirement permits
    another review; an uncertain local child or ambiguous write consumes the
    explicit run. The normal installed worker can recover fenced attempts
    only through durable local stop evidence and confirmed Server absence.
    """
    def __init__(self,root,agent_factory,*,retry_seconds=30,prepare_owner=None,require_hint=False,recover_stopped=False,
                 successor_factory=None):
        self.root=str(root)
        self.agent_factory=agent_factory
        self.prepare_owner=prepare_owner
        self.require_hint=require_hint
        if recover_stopped and (prepare_owner is None or not require_hint):
            raise ValueError('automatic stopped recovery requires normal installed owner')
        self.recover_stopped=recover_stopped
        self.renewable=False
        self.promotion_supported=False
        self.certificate_supported=False
        self.port_finalization_supported=False
        self.rollback_publication_supported=False
        self.successor_factory=successor_factory
        self._next_successor_provision=0
        self.retry_seconds=retry_seconds
        self.session=None
        self.finished=False
        self.suspended=True
        self.next_review=0
        self.release_owner=None
        self._reviewed_routes=None
        self._prompt_until=time.monotonic()+self.PROMPT_SECONDS

    # A lane that just ended is usually available again within seconds, once
    # the Server released it. Ask more often for a while, then settle down.
    PROMPT_SECONDS=120
    PROMPT_RETRY_SECONDS=2

    def _review_delay(self,*,ended=False):
        now=time.monotonic()
        if ended:
            self._prompt_until=now+self.PROMPT_SECONDS
        if now<self._prompt_until:
            return min(self.PROMPT_RETRY_SECONDS,self.retry_seconds)
        # Every other Agent waits a bounded time for one with something to publish.
        return min(5,self.retry_seconds) if self._reviewed_routes else self.retry_seconds

    def _report(self,what,exc):
        """Name why web publishing on this Agent ended, once per reason."""
        from drlink_mcp_tls import relay_failure_reason
        reason=relay_failure_reason(exc)
        if reason!=getattr(self,'_reported',None):
            self._reported=reason
            logging.getLogger(__name__).warning('web relay %s (%s)',what,reason)

    def _release_stopped_owner(self):
        if self.release_owner is not None:
            self.release_owner()
            self.release_owner=None

    def _await_stopped_recovery(self):
        # Only the normal installed owner may re-enter via the existing
        # durable stopped-attempt recovery. The consumed session is never
        # ticked again. Shutdown must not restart a finished worker.
        if self.recover_stopped and not self.finished:
            self.session=None
            self.next_review=time.monotonic()+self._review_delay(ended=True)
        else:
            self.finished=True
        self._release_stopped_owner()

    def _finish(self):
        session=self.session
        if session is None:
            if self.prepare_owner is not None:
                self._release_stopped_owner()
            return
        try:
            session.retire()
        except Exception:
            if not session.local_stopped:
                self.finished=True
                raise
            # No replay of the lost write. A new attempt can only follow
            # the durable stop proof and exact Server retirement fence.
            self._await_stopped_recovery()
            return
        if not session.local_stopped:
            self.finished=True
            raise ValueError('managed Relay local retirement unconfirmed')
        if session.reserve_started and not session.revocation_confirmed:
            self._await_stopped_recovery()
            return
        try:
            _record_managed_relay_retirement(session.agent.workspace,
                session.lease.get('lease_id') if session.lease else None)
        except Exception:
            self.finished=True
            raise
        self.session=None
        self.next_review=time.monotonic()+self._review_delay(ended=True)
        if self.prepare_owner is not None:
            self._release_stopped_owner()

    def suspend(self):
        self.suspended=True
        self._finish()

    def resume(self):
        self.suspended=False

    def retire(self):
        self.finished=True
        self._finish()

    def _advance_replacement(self):
        """One bounded explicit-owner rollover, never replay a consumed write."""
        session=self.session
        if (not self.promotion_supported or not self.renewable or self.successor_factory is None
                or session is None or session.finished or session.promotion_requested
                or not session.renewable or session.lease is None):
            return
        # Start early enough for the existing one-shot credential delivery,
        # two verified generations and bounded drain. No new timer/service.
        remaining=session.lease['expires_at']-time.time()
        if not 120<remaining<=600:
            return
        base=session.agent.workspace
        if session.successor_agent is None:
            now=time.monotonic()
            if now<self._next_successor_provision:
                return
            self._next_successor_provision=now+max(1,self.retry_seconds)
            try:
                if not os.path.lexists(base/'relay-replacement-intent.json'):
                    session.reserve_successor()
                # An acknowledged reservation can survive a local failure
                # before provisioning. Never replay reserve, use an existing
                # workspace, or re-enter after the material marker is written.
                _,_,link=session._unstarted_successor_receipt()
                attempt_id=link['attempt']['attempt_id']
                if os.path.lexists(base.parent/('attempt-'+attempt_id)):
                    return
                candidate=self.successor_factory(attempt_id)
                session.start_reserved_successor(candidate)
            except Exception:
                return
        if session.successor_local_stopped or session.successor_stop_required:
            return
        try:
            session.promote_reserved_successor()
        except Exception:
            # A not-yet-prepared candidate can be observed again. Once
            # the durable promotion intent exists, tick only reads status.
            return

    def tick(self,*,stopping=lambda:False):
        if self.finished or self.suspended or stopping():
            return
        import drlink_mgmt_sync as mgmt
        if self.session is None:
            if load_lifecycle_intent(self.root)!='running' or time.monotonic()<self.next_review:
                return
            self.next_review=time.monotonic()+self._review_delay()
            from importlib.util import find_spec
            if find_spec('cryptography') is None:
                # Do not hold up the other Agents with a relay that cannot start.
                self._report('unavailable',ValueError('python3-cryptography is not installed'))
                return
            try:
                if self.recover_stopped:
                    # Retained leases return RETIRE_REQUIRED on review.
                    # Recover the exact locally stopped attempt first;
                    # otherwise review alone would permanently block recovery.
                    self.release_owner=self.prepare_owner()
                    if self.release_owner is None:
                        return
                review=mgmt.request_private_web_relay_review(root=self.root,managed=True,fenced=True)
            except Exception:
                if self.recover_stopped:
                    self._release_stopped_owner()
                return  # no new reservation attempted
            # The Server lets this Agent in as soon as the running generation
            # has made room; a route count that changed announces that.
            if review.get('route_count')!=self._reviewed_routes:
                self._reviewed_routes=review.get('route_count')
                self.next_review=time.monotonic()+self._review_delay(ended=True)
            if (review.get('managed_lifecycle') is not True
                    or review.get('state')!='REVIEWED_INTENT'
                    or review.get('retained_lease') is not None):
                if self.recover_stopped:
                    self._release_stopped_owner()
                return
            from frp_frontend import _managed_relay_identity
            try:
                if self.prepare_owner is not None and not self.recover_stopped:
                    self.release_owner=self.prepare_owner()
                    if self.release_owner is None:
                        return  # busy or unfinished history; ordinary worker continues
                agent=self.agent_factory()
                attempt=_managed_relay_identity({'attempt_id':agent.workspace.name.removeprefix('attempt-'),
                    'sequence':review.get('managed_next_sequence')})
                _store_relay_receipt(agent.workspace,
                    {'state':'ATTEMPT','server_epoch':review['server_epoch'],
                     'plan_digest':review['plan_digest'],'managed_attempt':attempt},marker='managed-attempt.json')
                self.session=SharedPrivateRelaySession(agent,epoch=review['server_epoch'],
                    digest=review['plan_digest'],managed=True,managed_attempt=attempt,renewable=self.renewable)
            except (OSError,ValueError,TypeError,KeyError) as exc:
                # No reserve or child start took place. Preserve incomplete
                # local evidence, do not terminate ordinary reconciliation.
                self._report('not started',exc)
                self.finished=True
                self._release_stopped_owner()
                return
        try:
            self.session.certificate_supported=self.certificate_supported
            self.session.port_finalization_supported=self.port_finalization_supported
            self.session.rollback_publication_supported=self.rollback_publication_supported
            self.session.tick(stopping=stopping)
        except Exception as exc:
            # Only the exact completed local stop and confirmed revocation
            # allow a new attempt. Never swallow an unknown local child.
            self._report('stopped',exc)
            self._finish()
            return
        if self.session.finished:
            self._finish()
        elif not stopping():
            self._advance_replacement()


def _managed_receipt(path):
    """Read bounded, exact owner-only attempt evidence; never follow links."""
    import stat
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1
                or info.st_size>65536):
            raise ValueError('invalid managed Relay receipt ownership')
        data=stream.read(65537)
        if len(data)>65536:
            raise ValueError('managed Relay receipt exceeds bound')
    from frp_frontend import _unique_json
    value=json.loads(data,object_pairs_hook=_unique_json)
    if not isinstance(value,dict):
        raise ValueError('invalid managed Relay receipt')
    return value


def _validate_relay_replacement_intent(intent,prior,epoch,original_digest,attempt):
    """Validate the immutable parent and the exact separately observed plan.

    A certificate selection is evidence for a new reservation/cancellation,
    not authority to revive either child. Ordinary unchanged-plan history
    retains its original schema and all Server-side fences still apply.
    """
    from frp_frontend import _validate_web_relay_replacement
    from drlink_mgmt_sync import _certificate_successor_fields
    link=_validate_web_relay_replacement(intent.get('replacement'))
    expected={'state':'REPLACEMENT_ATTEMPT','owner_id':prior['owner_id'],
              'server_epoch':epoch,'plan_digest':original_digest,'replacement':link}
    if 'certificate_selection' in intent:
        selection=intent['certificate_selection']
        if (not isinstance(selection,dict) or set(selection)!={
                'original_plan_digest','effective_plan_digest','committed'}
                or selection['original_plan_digest']!=original_digest
                or not _certificate_successor_fields(selection['committed'])
                or selection['effective_plan_digest']!=selection['committed']['successor_plan_digest']
                or selection['effective_plan_digest']==original_digest):
            raise ValueError('Relay successor certificate selection changed')
        expected.update(plan_digest=selection['effective_plan_digest'],certificate_selection=selection)
    if 'port_finalization_selection' in intent:
        from frp_frontend import valid_port_finalization_candidate
        selection=intent['port_finalization_selection']
        if (not isinstance(selection,dict) or set(selection)!={
                'original_plan_digest','effective_plan_digest','committed'}
                or selection['original_plan_digest']!=original_digest
                or not valid_port_finalization_candidate(selection['committed'])
                or selection['committed']['prior_plan_digest']!=expected['plan_digest']
                or selection['effective_plan_digest']!=selection['committed']['successor_plan_digest']):
            raise ValueError('Relay successor Port finalization selection changed')
        expected.update(plan_digest=selection['effective_plan_digest'],port_finalization_selection=selection)
    if (intent!=expected or link['predecessor_lease_id']!=prior['lease_id']
            or link['predecessor_scope_digest']!=prior['scope_digest']
            or link['predecessor_attempt']!=attempt):
        raise ValueError('Relay successor intent changed')
    return link


def _cancel_unissued_relay_successor(root,base,prior,epoch,digest,attempt):
    """Fence one recorded reservation, including a lost reservation reply.

    A material-attempt marker requires the exact local candidate-stop
    receipt first. An unknown record cannot authorize a replay or a
    different lease retirement. Cold pair recovery remains explicit.
    """
    import drlink_mgmt_sync as mgmt
    from frp_frontend import _validate_web_relay_replacement
    path=base/'relay-replacement-intent.json'
    received=base/'relay-replacement-receipt.json'
    completed=base/'relay-replacement-cancelled.json'
    if not os.path.lexists(path):
        if os.path.lexists(received) or os.path.lexists(completed):
            raise ValueError('unidentified Relay successor history')
        return True
    intent=_managed_receipt(path)
    link=_validate_relay_replacement_intent(intent,prior,epoch,digest,attempt)
    digest=intent['plan_digest']
    lease=None
    if os.path.lexists(received):
        lease=_managed_receipt(received)
        if (lease.get('replacement')!=link or lease.get('owner_id')!=prior['owner_id']
                or lease.get('server_epoch')!=epoch or lease.get('lease_id')==prior['lease_id']
                or lease.get('scope_digest')==prior['scope_digest']):
            raise ValueError('Relay successor reservation receipt changed')
    started=base/'relay-replacement-started.json'
    stopped=base/'relay-replacement-local-stopped.json'
    if os.path.lexists(started):
        if lease is None or not os.path.lexists(stopped):
            raise ValueError('Relay successor local teardown unconfirmed')
        if (_managed_receipt(started)!={'state':'MATERIAL_ATTEMPT','replacement':link,
                'lease_id':lease['lease_id'],'scope_digest':lease['scope_digest'],
                'workspace':'attempt-'+link['attempt']['attempt_id']}
                or _managed_receipt(stopped)!={'state':'LOCAL_STOPPED',
                    'lease_id':lease['lease_id'],'replacement':link}):
            raise ValueError('Relay successor local teardown receipt changed')
    elif os.path.lexists(stopped):
        raise ValueError('unidentified Relay successor local stop')
    def validate_cancel(reply):
        if (reply.get('replacement')!=link or reply.get('owner_id')!=prior['owner_id']
                or reply.get('server_epoch')!=epoch or reply.get('plan_digest')!=digest
                or reply.get('state')!='CANCELLED' or reply.get('activation')!='NOT_ACTIVE'
                or reply.get('managed_attempt')!=link['attempt'] or reply.get('protocol_version')!=3
                or type(reply.get('lease_retained')) is not bool
                or reply.get('lease_id')==prior['lease_id']
                or lease is not None and reply.get('lease_id')!=lease['lease_id']):
            raise ValueError('Relay successor cancellation receipt changed')
        return not reply['lease_retained']
    if os.path.lexists(completed):
        if not validate_cancel(_managed_receipt(completed)):
            raise ValueError('Relay successor still retained')
        return True
    reply=mgmt.cancel_managed_web_relay_attempt(root=root,server_epoch=epoch,plan_digest=digest,
        managed_attempt=link['attempt'],expected_owner=prior['owner_id'],replacement=link)
    if not validate_cancel(reply):
        return False
    _store_relay_receipt(base,reply,marker='relay-replacement-cancelled.json')
    return True


_MANAGED_RELAY_HISTORY_FILES=frozenset({
    'managed-attempt.json','relay-attempt.json','relay-receipt.json','relay-retired.json',
    'relay-local-stopped.json','relay-replacement-intent.json','relay-replacement-receipt.json',
    'relay-replacement-started.json','relay-replacement-local-stopped.json',
    'relay-replacement-cancelled.json','relay-replacement-parent.json','relay-promotion-intent.json',
    'relay-promotion-confirmed.json','relay-promotion-settled.json','relay-promotion-adopted.json',
})


def _assert_managed_relay_material_absent(attempt, *, permitted=_MANAGED_RELAY_HISTORY_FILES):
    """Do not read or remove unknown content while checking retired history."""
    import stat
    info=attempt.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o700 or attempt.resolve(strict=True)!=attempt):
        raise ValueError('managed Relay attempt ownership unavailable')
    for path in attempt.iterdir():
        if path.name not in permitted:
            raise ValueError('managed Relay material absence unconfirmed')
        info=path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1 or info.st_size>65536):
            raise ValueError('invalid managed Relay history ownership')


def _assert_managed_relay_retirement(attempt,intent,receipt):
    import re
    if (set(receipt)!={'state','lease_id'} or receipt['state']!='RETIRED'
            or receipt['lease_id'] is not None and (
                not isinstance(receipt['lease_id'],str)
                or not re.fullmatch(r'[0-9a-f]{32}',receipt['lease_id']))):
        raise ValueError('managed Relay retirement identity invalid')
    _assert_managed_relay_material_absent(attempt)
    path=attempt/'relay-receipt.json'
    if os.path.lexists(path):
        lease=_managed_receipt(path)
        if (receipt['lease_id'] is None or lease.get('lease_id')!=receipt['lease_id']
                or lease.get('server_epoch')!=intent['server_epoch']):
            raise ValueError('managed Relay retirement lease changed')
    path=attempt/'relay-local-stopped.json'
    if os.path.lexists(path):
        stopped=_managed_receipt(path)
        # A sequence-fenced, lost reservation reply legitimately has no
        # local lease ID. The signed cancellation can supply its actual ID.
        if (stopped.get('state')!='LOCAL_STOPPED' or type(stopped.get('reserve_started')) is not bool
                or stopped.get('lease_id') is not None and stopped['lease_id']!=receipt['lease_id']
                or not stopped['reserve_started'] and receipt['lease_id'] is not None):
            raise ValueError('managed Relay retirement contradicts local stop')


def _record_managed_relay_retirement(attempt,lease_id):
    """Publish or read back the exact certificate-free terminal marker."""
    from frp_control_locks import fsync_dir
    receipt={'state':'RETIRED','lease_id':lease_id}
    intent=_managed_receipt(attempt/'managed-attempt.json')
    _assert_managed_relay_retirement(attempt,intent,receipt)
    path=attempt/'relay-retired.json'
    if os.path.lexists(path):
        if _managed_receipt(path)!=receipt or not fsync_dir(attempt):
            raise ValueError('managed Relay retirement readback unavailable')
        return
    _store_relay_receipt(attempt,receipt,marker='relay-retired.json')


def _managed_relay_attempts(base):
    """Enumerate only trusted managed attempt directories."""
    import stat
    import re
    base=Path(base)
    if not os.path.lexists(base):
        return
    info=base.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o700 or base.resolve(strict=True)!=base):
        raise ValueError('managed Relay history unavailable')
    for attempt in sorted(base.iterdir()):
        if not attempt.name.startswith('attempt-'):
            continue
        info=attempt.lstat()
        if (not re.fullmatch(r'attempt-[0-9a-f]{32}',attempt.name)
                or not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o700 or attempt.resolve(strict=True)!=attempt):
            raise ValueError('managed Relay attempt ownership unavailable')
        marker=attempt/'managed-attempt.json'
        if not os.path.lexists(marker):
            # Cold explicit attempts may have material but no managed
            # marker. Never treat nonempty unknown history as absence.
            if any(attempt.iterdir()):
                raise ValueError('unidentified private Relay attempt history')
            continue
        intent=_managed_receipt(marker)
        if (set(intent)-{'managed_attempt'}!={'state','server_epoch','plan_digest'} or intent['state']!='ATTEMPT'
                or not isinstance(intent['server_epoch'],str) or not intent['server_epoch']
                or not isinstance(intent['plan_digest'],str)
                or not re.fullmatch(r'[0-9a-f]{64}',intent['plan_digest'])):
            raise ValueError('managed Relay attempt identity invalid')
        if 'managed_attempt' in intent:
            from frp_frontend import _managed_relay_identity
            if _managed_relay_identity(intent['managed_attempt'])['attempt_id']!=attempt.name.removeprefix('attempt-'):
                raise ValueError('managed Relay attempt directory mismatch')
        retired=attempt/'relay-retired.json'
        if os.path.lexists(retired):
            _assert_managed_relay_retirement(attempt,intent,_managed_receipt(retired))
            continue
        yield attempt,intent


def _managed_relay_history_clear(base):
    try:
        return not list(_managed_relay_attempts(base))
    except (OSError,ValueError,TypeError,KeyError):
        return False


def _review_adopted_relay_history(attempt,intent):
    """Only a completely settled parent may reduce cold history to one lease."""
    from frp_frontend import _validate_web_relay_replacement
    receipt=_managed_receipt(attempt/'relay-promotion-adopted.json')
    lease=_managed_receipt(attempt/'relay-receipt.json')
    link=_validate_web_relay_replacement(lease['replacement'])
    if (set(receipt)!={'lease_id','replacement','selection_digest','ready_routes','predecessor_lease_id'}
            or receipt['lease_id']!=lease['lease_id'] or receipt['replacement']!=link
            or receipt['predecessor_lease_id']!=link['predecessor_lease_id']
            or link['attempt']!=intent['managed_attempt']
            or lease['server_epoch']!=intent['server_epoch']
            or _managed_receipt(attempt/'relay-replacement-parent.json')!={
                'state':'REPLACEMENT_PARENT','replacement':link,'lease_id':lease['lease_id']}):
        raise ValueError('managed Relay adopted history changed')
    parent=attempt.parent/('attempt-'+link['predecessor_attempt']['attempt_id'])
    import stat
    info=parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o700 or parent.resolve(strict=True)!=parent):
        raise ValueError('managed Relay adopted parent ownership unavailable')
    parent_intent=_managed_receipt(parent/'managed-attempt.json')
    old=_managed_receipt(parent/'relay-receipt.json')
    # Older same-plan adoption history stays readable. Cross-plan adoption
    # requires the parent's exact durable certificate-selection intent.
    parent_plan=parent_intent['plan_digest']
    if parent_plan!=intent['plan_digest']:
        replacement_intent=_managed_receipt(parent/'relay-replacement-intent.json')
        if (_validate_relay_replacement_intent(replacement_intent,old,parent_intent['server_epoch'],
                parent_plan,parent_intent['managed_attempt'])!=link
                or _managed_receipt(parent/'relay-replacement-receipt.json')!=lease):
            raise ValueError('managed Relay adopted certificate history changed')
        parent_plan=replacement_intent['plan_digest']
    if (parent_intent.get('managed_attempt')!=link['predecessor_attempt']
            or parent_intent.get('server_epoch')!=intent['server_epoch']
            or parent_plan!=intent['plan_digest']
            or old['lease_id']!=link['predecessor_lease_id']
            or old['scope_digest']!=link['predecessor_scope_digest']
            or old['owner_id']!=lease['owner_id']
            or _managed_receipt(parent/'relay-promotion-settled.json')!=receipt
            or _managed_receipt(parent/'relay-retired.json')!={
                'state':'RETIRED','lease_id':old['lease_id']}):
        raise ValueError('managed Relay adopted parent retirement unavailable')
    import re
    if (not isinstance(receipt['selection_digest'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',receipt['selection_digest'])
            or not isinstance(receipt['ready_routes'],list) or not 1<=len(receipt['ready_routes'])<=256
            or any(not isinstance(r,dict) or set(r)!={'publication_id','generation'}
                or not isinstance(r['publication_id'],str) or not 0<len(r['publication_id'])<=128
                or type(r['generation']) is not int or r['generation']<1 for r in receipt['ready_routes'])
            or len({r['publication_id'] for r in receipt['ready_routes']})!=len(receipt['ready_routes'])
            or _managed_receipt(parent/'relay-promotion-confirmed.json')!={
                k:v for k,v in receipt.items() if k!='predecessor_lease_id'}):
        raise ValueError('managed Relay adopted receipt invalid')
    # A validated historical promotion substitutes the initial review only
    # for exact stopped recovery. This is not a new reservation receipt.
    return {'protocol_version':3,'managed_next_sequence':link['attempt']['sequence'],
            'managed_lifecycle':True,'state':'REVIEWED_INTENT','retained_lease':None,
            'owner_id':lease['owner_id'],'server_epoch':intent['server_epoch'],
            'plan_digest':intent['plan_digest']}


def _review_stopped_relay_pair(parent,child):
    """Exact local-stop evidence for a consumed replacement, no cold PID inference."""
    from frp_frontend import _validate_web_relay_replacement
    parent_intent=_managed_receipt(parent/'managed-attempt.json')
    child_intent=_managed_receipt(child/'managed-attempt.json')
    prior=_managed_receipt(parent/'relay-receipt.json')
    lease=_managed_receipt(child/'relay-receipt.json')
    link=_validate_web_relay_replacement(lease['replacement'])
    replacement_intent=_managed_receipt(parent/'relay-replacement-intent.json')
    if _validate_relay_replacement_intent(replacement_intent,prior,parent_intent['server_epoch'],
            parent_intent['plan_digest'],parent_intent['managed_attempt'])!=link:
        raise ValueError('managed Relay stopped pair replacement changed')
    expected={'state':'ATTEMPT','server_epoch':parent_intent['server_epoch'],
              'plan_digest':replacement_intent['plan_digest'],'managed_attempt':link['attempt']}
    if (parent.parent!=child.parent or child_intent!=expected
            or child.name!='attempt-'+link['attempt']['attempt_id']
            or parent.name!='attempt-'+link['predecessor_attempt']['attempt_id']
            or parent_intent.get('managed_attempt')!=link['predecessor_attempt']
            or prior['lease_id']!=link['predecessor_lease_id']
            or prior['scope_digest']!=link['predecessor_scope_digest']
            or prior['owner_id']!=lease['owner_id']
            or prior['server_epoch']!=lease['server_epoch']
            or prior['server_epoch']!=parent_intent['server_epoch']
            or _managed_receipt(parent/'relay-local-stopped.json')!={
                'state':'LOCAL_STOPPED','reserve_started':True,'lease_id':prior['lease_id']}
            or _managed_receipt(parent/'relay-replacement-receipt.json')!=lease
            or _managed_receipt(parent/'relay-replacement-started.json')!={
                'state':'MATERIAL_ATTEMPT','replacement':link,'lease_id':lease['lease_id'],
                'scope_digest':lease['scope_digest'],'workspace':child.name}
            or _managed_receipt(parent/'relay-replacement-local-stopped.json')!={
                'state':'LOCAL_STOPPED','replacement':link,'lease_id':lease['lease_id']}
            or _managed_receipt(child/'relay-replacement-parent.json')!={
                'state':'REPLACEMENT_PARENT','replacement':link,'lease_id':lease['lease_id']}):
        raise ValueError('managed Relay stopped pair identity changed')
    allowed={'managed-attempt.json','relay-receipt.json','relay-replacement-parent.json','relay-retired.json'}
    _assert_managed_relay_material_absent(child,permitted=allowed)
    allowed={'managed-attempt.json','relay-attempt.json','relay-receipt.json','relay-local-stopped.json',
             'relay-replacement-parent.json','relay-promotion-adopted.json','relay-replacement-intent.json',
             'relay-replacement-receipt.json','relay-replacement-started.json',
             'relay-replacement-local-stopped.json','relay-replacement-cancelled.json',
             'relay-promotion-intent.json','relay-promotion-confirmed.json'}
    _assert_managed_relay_material_absent(parent,permitted=allowed)
    if os.path.lexists(parent/'relay-promotion-adopted.json'):
        _review_adopted_relay_history(parent,parent_intent)
    else:
        review=_managed_receipt(parent/'relay-attempt.json')
        if (review.get('protocol_version')!=3 or review.get('managed_lifecycle') is not True
                or review.get('state')!='REVIEWED_INTENT' or review.get('retained_lease') is not None
                or review.get('owner_id')!=prior['owner_id']
                or review.get('managed_next_sequence')!=link['predecessor_attempt']['sequence']
                or review.get('server_epoch')!=prior['server_epoch']
                or review.get('plan_digest')!=parent_intent['plan_digest']):
            raise ValueError('managed Relay stopped pair original review changed')
    return parent_intent,prior,lease


def _complete_stopped_relay_successor(parent,child):
    _,_,lease=_review_stopped_relay_pair(parent,child)
    cancelled=_managed_receipt(parent/'relay-replacement-cancelled.json')
    if (cancelled.get('lease_retained') is not False or cancelled.get('state')!='CANCELLED'
            or cancelled.get('protocol_version')!=3 or cancelled.get('activation')!='NOT_ACTIVE'
            or cancelled.get('lease_id')!=lease['lease_id']
            or cancelled.get('replacement')!=lease['replacement']
            or cancelled.get('owner_id')!=lease['owner_id']
            or cancelled.get('server_epoch')!=lease['server_epoch']
            or cancelled.get('managed_attempt')!=lease['replacement']['attempt']
            or cancelled.get('plan_digest')!=_managed_receipt(parent/'relay-replacement-intent.json')['plan_digest']):
        raise ValueError('managed Relay successor cancellation not confirmed')
    _record_managed_relay_retirement(child,lease['lease_id'])


def _reconcile_stopped_relay_pair(root,pending):
    """Fence only the exact pair with both local-stop receipts, never replay launch/promote."""
    import drlink_mgmt_sync as mgmt
    try:
        children=[p for p,_ in pending if os.path.lexists(p/'relay-replacement-parent.json')]
        # A promoted successor may itself have a parent. Select by the
        # exact new parent/child attempt link, not directory order.
        matches=[]
        for child in children:
            link=_managed_receipt(child/'relay-replacement-parent.json')['replacement']
            for parent,_ in pending:
                if parent.name=='attempt-'+link['predecessor_attempt']['attempt_id']:
                    matches.append((parent,child))
        if len(matches)!=1:
            raise ValueError('managed Relay stopped pair unavailable')
        parent,child=matches[0]
        intent,prior,lease=_review_stopped_relay_pair(parent,child)
        cleared=_cancel_unissued_relay_successor(root,parent,prior,
            intent['server_epoch'],intent['plan_digest'],intent['managed_attempt'])
        if not cleared:
            # For a committed pair the Server cannot release either side
            # until both have been fenced. Exact revoke is idempotent and
            # does not release a port; absence still needs signed review.
            mgmt.request_private_web_relay_lease_action(root=root,lease=prior,action='revoke')
            return {'state':'WAITING_SERVER_RETIREMENT','remaining':2}
        _complete_stopped_relay_successor(parent,child)
        # Continue through the existing single-attempt absence proof.
        return reconcile_stopped_managed_relay(root,parent.parent)
    except (OSError,ValueError,TypeError,KeyError,mgmt.MgmtSyncError):
        return {'state':'RECOVERY_REQUIRED','remaining':2}


def _relay_attempt_processes(attempts,*,proc=Path('/proc')):
    """Processes that use one of these attempt directories.

    The relay child has its attempt directory in its arguments and as its
    working directory, whichever process or service started it.
    """
    names=[os.fsencode(str(path)) for path in attempts]
    found=[]
    if not (proc/str(os.getpid())/'cmdline').is_file():
        raise ValueError('process inventory unavailable')
    for entry in proc.iterdir():
        if not entry.name.isdigit() or entry.name==str(os.getpid()):
            continue
        try:
            text=(entry/'cmdline').read_bytes()
            if any(name in text for name in names):
                found.append(int(entry.name))
                continue
            cwd=os.fsencode(os.readlink(entry/'cwd'))
            if any(cwd==name or cwd.startswith(name+b'/') for name in names):
                found.append(int(entry.name))
        except (FileNotFoundError,ProcessLookupError):
            continue  # ended meanwhile, or a kernel thread
    return found


def _remove_abandoned_relay_material(attempt):
    """Remove the credentials that a killed owner could not remove itself."""
    import stat
    from frp_control_locks import fsync_dir
    from frp_frontend import PrivateRelayMaterialDirectory
    for path in list(attempt.iterdir()):
        info=path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            continue
        if not path.name.startswith('relay-'):
            raise ValueError('unknown entry in managed Relay attempt')
        PrivateRelayMaterialDirectory._directory_identity(path)
        entries=list(path.iterdir())
        for entry in entries:
            info=entry.lstat()
            if (entry.name not in PrivateRelayMaterialDirectory._names or not stat.S_ISREG(info.st_mode)
                    or info.st_uid!=os.geteuid() or info.st_nlink!=1):
                raise ValueError('unknown entry in managed Relay material')
        for entry in entries:
            entry.unlink()
        path.rmdir()
        if not fsync_dir(attempt):
            raise ValueError('managed Relay material removal durability unavailable')


def adopt_ended_relay_attempts(base,*,processes=_relay_attempt_processes):
    """Complete the local stop that a killed worker or a power loss left open.

    The caller holds the private Relay owner lock, so no owner of an earlier
    attempt is left. Its child is proved gone by looking for it, not by a
    recorded PID or by age: a process that still uses the attempt directory
    leaves everything unchanged. Only then the abandoned credentials are
    removed and the ordinary stop receipt is written. The Server lease is
    released by the same signed reconciliation as after an orderly stop.
    """
    from frp_frontend import _validate_web_relay_replacement
    pending=[attempt for attempt,_ in _managed_relay_attempts(base)]
    links={}
    for child in pending:
        if os.path.lexists(child/'relay-replacement-parent.json'):
            link=_validate_web_relay_replacement(
                _managed_receipt(child/'relay-replacement-parent.json')['replacement'])
            parent=child.parent/('attempt-'+link['predecessor_attempt']['attempt_id'])
            if parent in pending:
                links[child]=(parent,link)
    ended=[attempt for attempt in pending if attempt not in links
           and not os.path.lexists(attempt/'relay-local-stopped.json')]
    if not ended:
        return False
    if processes(pending):
        raise ValueError('a process still uses an earlier managed Relay attempt')
    for attempt in pending:
        _remove_abandoned_relay_material(attempt)
        for name in ('relay-attempt.json','relay-receipt.json'):
            # A power loss can leave the name of a file that was never written.
            path=attempt/name
            if os.path.lexists(path) and path.lstat().st_size==0:
                path.unlink()
    for child,(parent,link) in links.items():
        if (os.path.lexists(parent/'relay-replacement-started.json')
                and not os.path.lexists(parent/'relay-replacement-local-stopped.json')):
            _store_relay_receipt(parent,{'state':'LOCAL_STOPPED','replacement':link,
                'lease_id':_managed_receipt(child/'relay-receipt.json')['lease_id']},
                marker='relay-replacement-local-stopped.json')
    for attempt in ended:
        receipt=attempt/'relay-receipt.json'
        lease_id=_managed_receipt(receipt)['lease_id'] if os.path.lexists(receipt) else None
        _store_relay_receipt(attempt,{'state':'LOCAL_STOPPED','lease_id':lease_id,
            'reserve_started':lease_id is not None or os.path.lexists(attempt/'relay-attempt.json')},
            marker='relay-local-stopped.json')
    logging.getLogger(__name__).warning('web relay: completed the stop of %d interrupted attempt(s)',len(ended))
    return True


RELAY_HISTORY_KEPT=50


def prune_managed_relay_history(base):
    """Keep the newest retired attempts; each one is a few small receipts."""
    base=Path(base)
    pending={attempt for attempt,_ in _managed_relay_attempts(base)}
    retired=sorted(((attempt/'relay-retired.json').lstat().st_mtime,attempt)
                   for attempt in base.iterdir() if attempt.name.startswith('attempt-')
                   and attempt not in pending and os.path.lexists(attempt/'relay-retired.json'))
    for _,attempt in retired[:-RELAY_HISTORY_KEPT]:
        _assert_managed_relay_material_absent(attempt)
        # The retirement receipt goes last: without it the rest is not history.
        for path in sorted(attempt.iterdir(),key=lambda p:p.name=='relay-retired.json'):
            path.unlink()
        attempt.rmdir()


def reconcile_stopped_managed_relay(root,base):
    """Reconcile only durable local-stop evidence, under all owner barriers.

    A lost reservation reply cannot identify a lease to revoke. An empty
    inventory alone cannot fence a delayed reservation request. Keep that
    attempt unresolved; never replay reservation or revoke an unrelated lease.
    A known receipt permits exact, idempotent revocation.
    No material, PID, or historical marker is deleted.
    """
    import drlink_mgmt_sync as mgmt
    import re
    try:
        pending=list(_managed_relay_attempts(base))
    except (OSError,ValueError,TypeError,KeyError):
        return {'state':'RECOVERY_REQUIRED','remaining':None}
    if not pending:
        return {'state':'CLEAR','remaining':0}
    # At most one exact replacement pair may be stopped-recovered.
    # Missing local evidence still requires explicit recovery.
    if len(pending)==2:
        return _reconcile_stopped_relay_pair(root,pending)
    if len(pending)!=1:
        return {'state':'RECOVERY_REQUIRED','remaining':len(pending)}
    attempt,intent=pending[0]
    try:
        stopped=_managed_receipt(attempt/'relay-local-stopped.json')
        if (set(stopped)!={'state','reserve_started','lease_id'}
                or stopped['state']!='LOCAL_STOPPED' or type(stopped['reserve_started']) is not bool
                or stopped['lease_id'] is not None and (
                    not isinstance(stopped['lease_id'],str)
                    or not re.fullmatch(r'[0-9a-f]{32}',stopped['lease_id']))
                or not stopped['reserve_started'] and stopped['lease_id'] is not None):
            raise ValueError('invalid local stop receipt')
        # stop() must have removed all owned material. Unknown residual files
        # remain for explicit recovery, never delete or inspect their contents.
        allowed={'managed-attempt.json','relay-attempt.json','relay-receipt.json',
                 'relay-local-stopped.json','relay-replacement-intent.json',
                 'relay-replacement-receipt.json','relay-replacement-cancelled.json',
                 'relay-replacement-parent.json','relay-promotion-adopted.json',
                 'relay-replacement-started.json','relay-replacement-local-stopped.json',
                 'relay-promotion-intent.json','relay-promotion-confirmed.json'}
        if os.path.lexists(attempt/'relay-replacement-started.json'):
            started=_managed_receipt(attempt/'relay-replacement-started.json')
            link=started['replacement']
            from frp_frontend import _validate_web_relay_replacement
            _validate_web_relay_replacement(link)
            child=attempt.parent/('attempt-'+link['attempt']['attempt_id'])
            if not os.path.lexists(child/'relay-retired.json'):
                raise ValueError('managed Relay successor retirement unconfirmed')
            _complete_stopped_relay_successor(attempt,child)
        elif any(os.path.lexists(attempt/name) for name in (
                'relay-replacement-local-stopped.json','relay-promotion-intent.json','relay-promotion-confirmed.json')):
            raise ValueError('unidentified managed Relay promotion history')
        _assert_managed_relay_material_absent(attempt,permitted=allowed)
        lease=None
        if stopped['lease_id'] is None and any(os.path.lexists(attempt/name) for name in (
                'relay-replacement-intent.json','relay-replacement-receipt.json','relay-replacement-cancelled.json')):
            raise ValueError('Relay successor lacks known predecessor')
        if not stopped['reserve_started'] and os.path.lexists(attempt/'relay-receipt.json'):
            raise ValueError('unexpected reservation receipt')
        if stopped['reserve_started']:
            fenced=intent.get('managed_attempt')
            adopted=attempt/'relay-promotion-adopted.json'
            if os.path.lexists(adopted):
                prior=_review_adopted_relay_history(attempt,intent)
            else:
                prior=_managed_receipt(attempt/'relay-attempt.json')
            if (prior.get('protocol_version')!=(3 if fenced else 2)
                    or fenced is not None and prior.get('managed_next_sequence')!=fenced['sequence']
                    or prior.get('managed_lifecycle') is not True
                    or prior.get('state')!='REVIEWED_INTENT' or prior.get('retained_lease') is not None
                    or prior.get('server_epoch')!=intent['server_epoch']
                    or prior.get('plan_digest')!=intent['plan_digest']):
                raise ValueError('managed Relay original review invalid')
            if stopped['lease_id'] is not None:
                lease=_managed_receipt(attempt/'relay-receipt.json')
                fields=('lease_id','owner_id','server_epoch','scope_digest','expires_at')
                if (lease.get('lease_id')!=stopped['lease_id']
                        or lease.get('owner_id')!=prior.get('owner_id')
                        or lease.get('server_epoch')!=intent['server_epoch']):
                    raise ValueError('managed Relay retained receipt mismatch')
                lease={k:lease[k] for k in fields}
                if not _cancel_unissued_relay_successor(root,attempt,lease,intent['server_epoch'],
                                                         intent['plan_digest'],fenced):
                    return {'state':'WAITING_SERVER_RETIREMENT','remaining':1}
            elif fenced is not None:
                # The v3 review / v2 reservation sequence is durable on the
                # server. Cancellation consumes it before or after reserve.
                if os.path.lexists(attempt/'relay-receipt.json'):
                    raise ValueError('ambiguous local Relay receipt')
                cancelled=mgmt.cancel_managed_web_relay_attempt(root=root,
                    server_epoch=intent['server_epoch'],plan_digest=intent['plan_digest'],
                    managed_attempt=fenced,expected_owner=prior['owner_id'])
                if cancelled['owner_id']!=prior['owner_id']:
                    raise ValueError('managed Relay recovery owner changed')
                if cancelled['lease_retained']:
                    return {'state':'WAITING_SERVER_RETIREMENT','remaining':1}
                _record_managed_relay_retirement(attempt,cancelled['lease_id'])
                return {'state':'CLEAR','remaining':0}
            else:
                # Historical v1 reservation cannot be fenced by an empty snapshot.
                return {'state':'AMBIGUOUS_RESERVATION','remaining':1}
            if (not isinstance(lease['owner_id'],str)
                    or not re.fullmatch(r'[0-9a-f]{32}',lease['owner_id'])
                    or not isinstance(lease['scope_digest'],str)
                    or not re.fullmatch(r'[0-9a-f]{64}',lease['scope_digest'])
                    or type(lease['expires_at']) is not int or lease['expires_at']<=0):
                raise ValueError('invalid retained lease receipt')
            review=mgmt.request_private_web_relay_review(root=root,managed=True)
            if (review.get('managed_lifecycle') is not True
                    or review['owner_id']!=prior.get('owner_id')
                    or review['server_epoch']!=intent['server_epoch']):
                raise ValueError('managed Relay recovery authority changed')
            retained=review['retained_lease']
            if retained is not None:
                if lease is None or retained!=lease:
                    return {'state':'RECOVERY_REQUIRED','remaining':1}
                mgmt.request_private_web_relay_lease_action(root=root,lease=lease,action='revoke')
                # Revocation is not release. A subsequent signed inventory
                # must confirm absence before writing retirement completion.
                review=mgmt.request_private_web_relay_review(root=root,managed=True)
                if (review.get('managed_lifecycle') is not True
                        or review['owner_id']!=prior.get('owner_id')
                        or review['server_epoch']!=intent['server_epoch']
                        or review['retained_lease'] is not None):
                    return {'state':'WAITING_SERVER_RETIREMENT','remaining':1}
        _record_managed_relay_retirement(attempt,stopped['lease_id'])
        return {'state':'CLEAR','remaining':0}
    except (OSError,ValueError,TypeError,KeyError,mgmt.MgmtSyncError):
        return {'state':'RECOVERY_REQUIRED','remaining':1}


def installed_managed_relay_recover():
    """Explicit recovery; never starts a child, removes files or changes policy."""
    import sys
    from drlink_frpc_supervisor import PrivateWebRelayAgent
    from drlink_mgmt_sync import agent_management_transport
    from drlink_v24_runtime import _client_state_path
    state=_client_state_path('/')
    if sys.platform!='linux' or os.geteuid()!=0 or state!=Path('/etc/frp/client-state.json'):
        raise ValueError('managed Relay requires canonical Agent state')
    with ExitStack() as locks:
        for name in ('client-private-relay-owner.lock','client-software-upgrade.lock','client-synchronize.lock'):
            locks.enter_context(_relay_lock(state.with_name(name)))
        if _relay_pending(state):
            return {'state':'RECOVERY_REQUIRED','remaining':None}
        try:
            adopt_ended_relay_attempts(PrivateWebRelayAgent.INSTALLED_WORKSPACE)
        except (OSError,ValueError,TypeError,KeyError):
            pass  # reported as RECOVERY_REQUIRED below
        with agent_management_transport():
            return reconcile_stopped_managed_relay('/',PrivateWebRelayAgent.INSTALLED_WORKSPACE)


def _normal_installed_managed_state(root):
    """Only canonical root-owned installed Linux Agent, never fixture/macOS/Windows."""
    import sys
    import stat
    from drlink_control_db import resolve_root
    from drlink_v24 import detect_cli_role
    from drlink_v24_runtime import _client_state_path
    if (sys.platform!='linux' or os.geteuid()!=0 or root not in (None,'','/')
            or resolve_root(None) not in ('','/') or detect_cli_role('/')!='agent'):
        return None
    state=_client_state_path('/')
    if state!=Path('/etc/frp/client-state.json'):
        return None
    try:
        for parent in state.parents:
            info=parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0
                    or info.st_mode&0o022 or parent.resolve(strict=True)!=parent):
                return None
        info=state.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or state.resolve(strict=True)!=state):
            return None
    except OSError:
        return None
    return state


def observe_installed_managed_ingress(root):
    """One live signed status query for the current local attempt; never cache readiness."""
    from drlink_frpc_supervisor import PrivateWebRelayAgent
    import drlink_mgmt_sync as mgmt
    try:
        if _normal_installed_managed_state(root) is None or load_lifecycle_intent(root)!='running':
            return None
        attempts=list(_managed_relay_attempts(PrivateWebRelayAgent.INSTALLED_WORKSPACE))
        if len(attempts)!=1:
            return None
        attempt,intent=attempts[0]
        if os.path.lexists(attempt/'relay-local-stopped.json'):
            return None
        lease=_managed_receipt(attempt/'relay-receipt.json')
        if lease.get('server_epoch')!=intent['server_epoch']:
            return None
        status=mgmt.request_private_web_relay_lease_action(root=root,lease=lease,
                                                          action='status',observe_ingress=True)
        if (load_lifecycle_intent(root)!='running' or not attempt.is_dir()
                or os.path.lexists(attempt/'relay-local-stopped.json')
                or os.path.lexists(attempt/'relay-retired.json')
                or list(_managed_relay_attempts(PrivateWebRelayAgent.INSTALLED_WORKSPACE))!=attempts
                or _managed_receipt(attempt/'relay-receipt.json')!=lease):
            return None
        return status
    except (OSError,ValueError,TypeError,KeyError,mgmt.MgmtSyncError):
        return None


def _normal_installed_managed_relay(root):
    """Lazy normal-worker integration; no new service, unit flag or policy."""
    state=_normal_installed_managed_state(root)
    if state is None:
        return None
    import secrets
    from frp_control_locks import LockTimeout
    from drlink_frpc_supervisor import PrivateWebRelayAgent
    reported=[None]
    def report(reason):
        # Once per reason: the Server or a maintenance writer is often awaited.
        if reason!=reported[0]:
            reported[0]=reason
            if reason:
                logging.getLogger(__name__).warning('web relay waits (%s)',reason)
    def prepare():
        owner=ExitStack()
        try:
            if _normal_installed_managed_state(root)!=state:
                return None
            owner.enter_context(_relay_lock(state.with_name('client-private-relay-owner.lock')))
            # Never race a maintenance writer while inspecting local state.
            # Session tick rechecks both locks and pending state before reserve.
            with ExitStack() as locks:
                for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                    locks.enter_context(_relay_lock(state.with_name(name)))
                if _relay_pending(state):
                    owner.close()
                    return None
                base=PrivateWebRelayAgent.INSTALLED_WORKSPACE
                attempts=list(_managed_relay_attempts(base))
                if attempts:
                    # Only sequence-fenced, durably stopped attempts can
                    # participate in normal recovery. Historical unfenced
                    # ambiguity and unknown children remain explicit.
                    state_=None
                    if len(attempts)<=2 and all('managed_attempt' in intent for _,intent in attempts):
                        adopt_ended_relay_attempts(base)
                        state_=reconcile_stopped_managed_relay(root,base).get('state')
                    if state_!='CLEAR' or not _managed_relay_history_clear(base):
                        report('earlier attempt: '+(state_ or 'RECOVERY_REQUIRED'))
                        owner.close()
                        return None
                if base.is_dir():
                    prune_managed_relay_history(base)
            report(None)
            return owner.close
        except LockTimeout:
            owner.close()
            return None
        except (OSError,ValueError,TypeError,KeyError) as exc:
            from drlink_mcp_tls import relay_failure_reason
            report(relay_failure_reason(exc))
            owner.close()
            return None
        except BaseException:
            owner.close()
            raise
    def create():
        workspace=PrivateWebRelayAgent.provision_installed_attempt(secrets.token_hex(16))
        return PrivateWebRelayAgent('/',workspace=workspace,
            binary=PrivateWebRelayAgent.INSTALLED_BINARY,installed=True)
    def successor(attempt_id):
        workspace=PrivateWebRelayAgent.provision_installed_attempt(attempt_id)
        return PrivateWebRelayAgent('/',workspace=workspace,
            binary=PrivateWebRelayAgent.INSTALLED_BINARY,installed=True)
    return ManagedPrivateRelayLifecycle('/',create,prepare_owner=prepare,require_hint=True,recover_stopped=True,
                                        successor_factory=successor)


def installed_managed_relay_start():
    """Internal selected Linux worker; no unit/default activation change."""
    import secrets
    from drlink_frpc_supervisor import PrivateWebRelayAgent
    from drlink_mgmt_sync import agent_management_transport
    from drlink_v24_runtime import _client_state_path
    import sys
    state=_client_state_path('/')
    if sys.platform!='linux' or os.geteuid()!=0 or state!=Path('/etc/frp/client-state.json'):
        raise ValueError('managed Relay requires canonical Agent state')
    with ExitStack() as owner:
        owner.enter_context(_relay_lock(state.with_name('client-private-relay-owner.lock')))
        if not _managed_relay_history_clear(PrivateWebRelayAgent.INSTALLED_WORKSPACE):
            # The normal worker may reconcile only exact, fenced stopped
            # history; unknown or unfenced evidence remains explicit.
            owner.close()
            return worker('/')
        def create():
            workspace=PrivateWebRelayAgent.provision_installed_attempt(secrets.token_hex(16))
            return PrivateWebRelayAgent('/',workspace=workspace,
                binary=PrivateWebRelayAgent.INSTALLED_BINARY,installed=True)
        relay=ManagedPrivateRelayLifecycle('/',create)
        relay.release_owner=owner.close
        with agent_management_transport():
            return _worker_loop('/',relay=relay)


def installed_private_relay_start(attempt_id, *, epoch, digest):
    """Select a reviewed Relay attempt within the ordinary Linux worker."""
    from drlink_frpc_supervisor import PrivateWebRelayAgent
    from drlink_mgmt_sync import agent_management_transport
    if not epoch or not digest:
        raise ValueError('explicit private Relay plan required')
    import re
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('explicit private Relay digest invalid')
    if load_lifecycle_intent('/') != 'running':
        raise ValueError('private Relay Agent is paused')
    try:
        workspace = PrivateWebRelayAgent.provision_installed_attempt(attempt_id)
    except FileExistsError:
        # A systemd restart may replay the service arguments, not the
        # reservation. Ordinary Agent service remains available; unknown
        # retained material/lease still requires explicit retirement.
        return worker('/')
    agent=PrivateWebRelayAgent('/',workspace=workspace,
        binary=PrivateWebRelayAgent.INSTALLED_BINARY,installed=True)
    relay=SharedPrivateRelaySession(agent,epoch=epoch,digest=digest)
    with ExitStack() as owner:
        owner.enter_context(_relay_lock(relay.state.with_name('client-private-relay-owner.lock')))
        relay.release_owner=owner.close
        with agent_management_transport():
            return _worker_loop('/',relay=relay)


def rollback_generation_heartbeat_delay(result,idle):
    if isinstance(result,dict) and result.get("port_web_rollback_generation_state") in (
            "GENERATION_STAGED","REGISTRATION_PROOF_RETAINED","NATIVE_LAUNCH_RETAINED","NATIVE_CHILD_OBSERVED",
            "ADOPTION_RETAINED","ADOPTED_CHILD_OBSERVED","RESTART_REVIEW_OBSERVED_NOT_ACTIVE",
            "RESTART_REGISTRATION_PREPARED_NOT_ACTIVE","RESTART_REGISTRATION_PENDING_NOT_ACTIVE",
            "RESTART_NATIVE_LAUNCH_RETAINED_NOT_ACTIVE","RESTART_NATIVE_CHILD_OBSERVED_NOT_ACTIVE",
            "RESTART_CONTINUATION_RETAINED_NOT_ACTIVE","RESTART_CONTINUED_CHILD_OBSERVED_NOT_ACTIVE",
            "RESTART_CONTINUATION_PENDING_NOT_ACTIVE"):
        return min(idle,2)
    return idle


def _worker_loop(root: Optional[str] = None, *, relay=None) -> int:
    idle = max(5, int(os.environ.get("DRLINK_LIFECYCLE_IDLE_SECONDS") or DEFAULT_IDLE_SECONDS))
    retry = max(1, int(os.environ.get("DRLINK_LIFECYCLE_RETRY_SECONDS") or DEFAULT_RETRY_SECONDS))
    from drlink_mcp_runtime import publish_runtime_metrics
    backoff = retry
    next_reconcile = 0
    stopping = False
    previous = {}
    if relay is not None:
        import signal
        def stop(*_):
            nonlocal stopping
            stopping = True
        previous = {sig:signal.signal(sig,stop) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        while not stopping:
            if time.monotonic() >= next_reconcile:
                try:
                    result = reconcile_once(root)
                    publish_runtime_metrics()
                    status = str(result.get("status") or "").upper()
                except KeyboardInterrupt:
                    return 0
                except Exception:
                    publish_runtime_metrics()
                    status = "OFFLINE"
                failed = status in ("OFFLINE", "DEGRADED", "DEFERRED")
                if isinstance(relay,ManagedPrivateRelayLifecycle):
                    if (failed or status=="PAUSED"
                            or relay.require_hint and (result or {}).get("web_relay_review_v3") is not True):
                        relay.suspend()
                    else:
                        relay.renewable=(result or {}).get("web_relay_renew_v1") is True
                        relay.promotion_supported=(result or {}).get("web_relay_promotion_v4") is True
                        relay.certificate_supported=(result or {}).get("web_relay_certificate_v5") is True
                        relay.port_finalization_supported=(result or {}).get("web_relay_port_finalization_v6") is True
                        relay.rollback_publication_supported=(result or {}).get("web_relay_rollback_publication_v7") is True
                        relay.resume()
                elif relay is not None and (failed or status == "PAUSED"):
                    # Never catch a failed teardown as a heartbeat failure.
                    relay.retire()
                if failed:
                    delay = backoff
                    backoff = min(MAX_RETRY_SECONDS, max(retry, backoff * 2))
                else:
                    # Candidate receipts are fresh for <5 seconds; the normal
                    # 30-second heartbeat can miss the entire registration
                    # grant. Accelerate only while authenticated rollback work
                    # is present. No new grant, spawn or restart is implied.
                    delay = rollback_generation_heartbeat_delay(result,idle)
                    backoff = retry
                next_reconcile = time.monotonic() + delay
            if relay is not None and not relay.finished and not stopping:
                # Never replay a failed/ambiguous reservation. Normal
                # installed recovery may reconcile a durable stopped attempt.
                # Unknown local child errors propagate for cgroup cleanup.
                relay.tick(stopping=lambda:stopping)
            if not stopping:
                delay=max(0,next_reconcile-time.monotonic())
                if relay is not None and not relay.finished:
                    if isinstance(relay,ManagedPrivateRelayLifecycle) and relay.require_hint:
                        if relay.session is not None:
                            delay=min(delay,1)
                        elif not relay.suspended:
                            delay=min(delay,max(0,relay.next_review-time.monotonic()))
                    else:
                        delay=min(delay,1)  # bounded lease/SIGTERM observation
                time.sleep(delay)
        return 0
    finally:
        try:
            if relay is not None:
                relay.retire()
        finally:
            if previous:
                for sig,handler in previous.items():
                    signal.signal(sig,handler)


def private_relay_worker(root, *, workspace, binary, epoch=None, digest=None, retire_only=False, review_only=False, installed=False):
    """Explicit isolated one-shot mode of the existing portable lifecycle worker.

    Readiness is not authorization to start. No automatic re-reservation,
    startup on the installed root, or cleanup of unknown cold material.
    """
    from drlink_frpc_supervisor import PrivateWebRelayAgent
    if retire_only and review_only:
        raise ValueError('conflicting private Relay modes')
    options={'installed':True} if installed else {}
    agent=PrivateWebRelayAgent(root,workspace=workspace,binary=binary,**options)
    base=agent.workspace
    state=_relay_state_path(agent)
    # Preserve the exclusive one-shot fixture path. Installed explicit owners
    # also share the owner lock with the normal lifecycle selection.
    with ExitStack() as locks:
        if installed:
            locks.enter_context(_relay_lock(state.with_name('client-private-relay-owner.lock')))
        for path in (state.with_name('client-software-upgrade.lock'),
                     state.with_name('client-synchronize.lock'),
                     base/'relay-owner.lock'):
            locks.enter_context(_relay_lock(path))
        if not (retire_only or review_only) and _relay_pending(state):
            raise ValueError('pending Agent transaction recovery')
        return _private_relay_worker_owned(agent,epoch=epoch,digest=digest,
            retire_only=retire_only,review_only=review_only)


def _private_relay_worker_owned(agent,*,epoch,digest,retire_only,review_only):
    import signal
    import drlink_mgmt_sync as mgmt
    base=agent.workspace
    receipt=mgmt.request_private_web_relay_review(root=str(agent.root))
    if review_only:
        return receipt
    if retire_only:
        retained=receipt['retained_lease']
        # No local process identity is reconstructed from a stale file.
        # This only asks Server authority to fence the exact old lease.
        if retained is None:
            return {"state":"NO_RETAINED_LEASE","activation":"NOT_ACTIVE"}
        return mgmt.request_private_web_relay_lease_action(root=str(agent.root),
            lease=retained,action='revoke')
    if (receipt['state']!='REVIEWED_INTENT' or receipt['server_epoch']!=epoch
            or receipt['plan_digest']!=digest or load_lifecycle_intent(str(agent.root))!='running'):
        raise ValueError('explicit private Relay plan is not current')
    # Consume before any potentially ambiguous reservation.
    _store_relay_receipt(base,receipt,initial=True)
    stopping=False
    def stop(*_):
        nonlocal stopping
        stopping=True
    previous={sig:signal.signal(sig,stop) for sig in (signal.SIGINT,signal.SIGTERM)}
    lease=None
    try:
        if stopping:
            raise ValueError('private Relay worker stopping')
        lease=mgmt.request_private_web_relay_reservation(root=str(agent.root),
            server_epoch=epoch,plan_digest=digest)
        _store_relay_receipt(base,lease)
        if stopping or load_lifecycle_intent(str(agent.root))!='running':
            raise ValueError('private Relay worker stopping')
        result=agent.start(lease)
        while not stopping and load_lifecycle_intent(str(agent.root))=='running':
            result=agent.reconcile()
            if result['state']!='CHILD_STARTED':
                break
            time.sleep(1)
        return {"state":"RETIRE_REQUIRED","activation":"NOT_ACTIVE","lease_id":lease["lease_id"]}
    finally:
        try:
            try:
                agent.stop()
            finally:
                if lease is not None:
                    mgmt.request_private_web_relay_lease_action(root=str(agent.root),lease=lease,action='revoke')
        finally:
            for sig,handler in previous.items():
                signal.signal(sig,handler)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    worker_cmd = sub.add_parser("worker")
    worker_cmd.add_argument("--private-relay-attempt", help=argparse.SUPPRESS)
    worker_cmd.add_argument("--private-relay-managed",action="store_true",help=argparse.SUPPRESS)
    worker_cmd.add_argument("--epoch", help=argparse.SUPPRESS)
    worker_cmd.add_argument("--digest", help=argparse.SUPPRESS)
    once_cmd = sub.add_parser("once")
    disconnect_cmd = sub.add_parser("disconnect")
    intent_cmd = sub.add_parser("set-intent")
    sub.add_parser("private-relay-recover",help=argparse.SUPPRESS)
    relay_cmd = sub.add_parser("private-relay")
    relay_cmd.add_argument("--root",required=True)
    relay_cmd.add_argument("--workspace",required=True)
    relay_cmd.add_argument("--binary",required=True)
    relay_cmd.add_argument("--epoch")
    relay_cmd.add_argument("--digest")
    relay_cmd.add_argument("--installed",action="store_true",help=argparse.SUPPRESS)
    relay_mode=relay_cmd.add_mutually_exclusive_group()
    relay_mode.add_argument("--retire-only",action="store_true")
    relay_mode.add_argument("--review-only",action="store_true")
    for item in (worker_cmd, once_cmd, disconnect_cmd, intent_cmd):
        item.add_argument("--root", default=None)
    intent_cmd.add_argument("intent", choices=sorted(VALID_INTENTS))
    args = parser.parse_args(argv)
    if args.command == "private-relay-recover":
        try:
            result=installed_managed_relay_recover()
        except Exception:
            print("Private Relay recovery unavailable.",file=__import__('sys').stderr)
            return 1
        print(json.dumps(result,sort_keys=True))
        return 0 if result["state"]=="CLEAR" else 1
    if args.command == "private-relay":
        if not (args.retire_only or args.review_only) and (not args.epoch or not args.digest):
            parser.error("private-relay requires the explicitly reviewed epoch and digest")
        try:
            result=private_relay_worker(args.root,workspace=args.workspace,binary=args.binary,
                epoch=args.epoch,digest=args.digest,retire_only=args.retire_only,review_only=args.review_only,
                installed=args.installed)
        except Exception:
            print("Private Relay retirement or review required.",file=__import__('sys').stderr)
            return 1
        print(json.dumps(result,sort_keys=True))
        return 0
    if args.command == "worker":
        selected = (args.private_relay_attempt, args.epoch, args.digest)
        if args.private_relay_managed:
            if any(item is not None for item in selected) or args.root not in (None,'/'):
                parser.error("managed installed Relay is exclusive with explicit attempts")
            return installed_managed_relay_start()
        if any(item is not None for item in selected):
            if not all(selected) or args.root not in (None, '/'):
                parser.error("installed Relay worker requires explicit attempt, epoch and digest")
            try:
                result = installed_private_relay_start(args.private_relay_attempt,
                    epoch=args.epoch, digest=args.digest)
            except Exception:
                print("Private Relay retirement or review required.",file=__import__('sys').stderr)
                return 1
            return result if isinstance(result,int) else 0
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

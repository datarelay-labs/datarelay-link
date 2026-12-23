#!/usr/bin/env python3
"""Shared Data Relay Link 3.0 Core Management Application Service.

This module is transport-neutral. Web and MCP adapters authenticate externally,
then pass an immutable actor context here. Product validation, authorization,
query/change semantics, and handler dispatch stay in this single Core boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

from drlink_control_db import ControlPlaneError
from drlink_management_catalog import (
    PLUGIN_NO,
    MANAGEMENT_TOOLS,
    management_permission,
    management_tool,
    mcp_management_descriptors,
    validate_catalog,
)
from drlink_management_change import (
    IMPLEMENTED_MANAGEMENT_CHANGE_TOOLS,
    ManagementChangeService,
)
from drlink_management_service import (
    IMPLEMENTED_MANAGEMENT_TOOLS,
    ManagementQueryService,
)
from drlink_management_guided import GuidedChangeService
from drlink_management_enrollment import ManagementEnrollmentService
from drlink_management_remote_service import ManagementRemoteServiceService
from drlink_management_host_lifecycle import (
    ManagedHostLifecycleService, ManagedHostAdmissionService,
)
from drlink_policy_safety import PolicySafetyService
import drlink_policy_safety as policy_safety
from drlink_management_system import ManagementSystemService
from drlink_management_temporary_access_requests import (
    REVIEW_PERMISSION,
    REQUEST_PERMISSION,
    TemporaryAccessRequestService,
)
from drlink_management_drafts import (
    DRAFT_ADMIN,
    DRAFT_OBSERVE,
    DRAFT_OPERATE,
    ManagementDraftService,
)

IMPLEMENTED_GUIDED_CHANGE_TOOLS = frozenset(
    {
        "drlink_guided_change_preview",
        "drlink_guided_change_apply",
        "drlink_remote_service_preview",
        "drlink_remote_service_apply",
    }
)

IMPLEMENTED_MANAGEMENT_JOB_TOOLS = frozenset(
    {
        "drlink_diagnostic_job_start",
        # Rollout Apply remains a catalog contract until exact-HEAD Agent
        # updater, signed artifact and rollback qualification are verified.
        # Do not advertise a permanently fail-closed handler as implemented.
    }
)

SURFACE_MCP = "MCP"
SURFACE_WEB = "WEB"
SUPPORTED_SURFACES = frozenset({SURFACE_MCP, SURFACE_WEB})


class ManagementAuthorizationError(ControlPlaneError):
    """Authenticated actor lacks the management permission for an operation."""


@dataclass(frozen=True)
class ManagementActor:
    actor_id: str
    permissions: frozenset[str]
    role: str = ""

    @classmethod
    def authenticated(
        cls,
        actor_id: str,
        permissions: set[str] | frozenset[str] | tuple[str, ...],
        *,
        role: str = "",
    ) -> "ManagementActor":
        ident = str(actor_id or "").strip()
        if not ident:
            raise ManagementAuthorizationError("Authenticated management actor is required.")
        if len(ident) > 256:
            raise ManagementAuthorizationError("Management actor identity is too long.")
        normalized = frozenset(str(item or "").strip().lower() for item in permissions)
        normalized = frozenset(item for item in normalized if item)
        return cls(ident, normalized, str(role or "").strip())


def implemented_management_tool_names() -> frozenset[str]:
    """Derive readiness from Core service registries, not a copied adapter list."""
    names = (
        frozenset(IMPLEMENTED_MANAGEMENT_TOOLS)
        | frozenset(IMPLEMENTED_MANAGEMENT_CHANGE_TOOLS)
        | frozenset(IMPLEMENTED_GUIDED_CHANGE_TOOLS)
        | frozenset(IMPLEMENTED_MANAGEMENT_JOB_TOOLS)
    )
    catalog = frozenset(tool.name for tool in MANAGEMENT_TOOLS)
    unknown = names - catalog
    if unknown:
        raise RuntimeError("implemented management tool is absent from catalog: %s" % sorted(unknown))
    return names


def _validate_input(tool, arguments: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, Mapping):
        raise ControlPlaneError("Management operation arguments must be an object.")
    schema = dict(tool.input_schema)
    properties = dict(schema.get("properties") or {})
    required = tuple(schema.get("required") or ())
    data = dict(arguments)
    missing = [name for name in required if name not in data]
    if missing:
        raise ControlPlaneError(
            "Management operation is missing required input: %s." % ", ".join(missing)
        )
    unknown = sorted(set(data) - set(properties))
    if unknown and schema.get("additionalProperties") is False:
        raise ControlPlaneError(
            "Management operation has unsupported input: %s." % ", ".join(unknown)
        )
    for name, value in data.items():
        expected = str((properties.get(name) or {}).get("type") or "")
        if value is None:
            continue
        if expected == "string" and not isinstance(value, str):
            raise ControlPlaneError("Management input '%s' must be a string." % name)
        if expected == "integer" and (
            isinstance(value, bool) or not isinstance(value, int)
        ):
            raise ControlPlaneError("Management input '%s' must be an integer." % name)
        if expected == "object" and not isinstance(value, Mapping):
            raise ControlPlaneError("Management input '%s' must be an object." % name)
        if expected == "array" and not isinstance(value, list):
            raise ControlPlaneError("Management input '%s' must be an array." % name)
        if expected == "boolean" and not isinstance(value, bool):
            raise ControlPlaneError("Management input '%s' must be a boolean." % name)
    return data


class ManagementCoreService:
    """One Core application boundary shared by Web and Management MCP."""

    def __init__(self, root: Optional[str] = None):
        self.root = root
        validate_catalog()
        self._ready = implemented_management_tool_names()
        missing_handlers = sorted(
            name for name in self._ready if not callable(getattr(self, "_invoke_" + name, None))
        )
        if missing_handlers:
            raise RuntimeError(
                "implemented management tool has no Core dispatcher: %s" % missing_handlers
            )

    @property
    def ready_tool_names(self) -> frozenset[str]:
        return self._ready

    def _authorize(self, actor: ManagementActor, tool, surface: str) -> None:
        if not isinstance(actor, ManagementActor) or not actor.actor_id:
            raise ManagementAuthorizationError("Authenticated management actor is required.")
        normalized_surface = str(surface or "").strip().upper()
        if normalized_surface not in SUPPORTED_SURFACES:
            raise ManagementAuthorizationError("Unsupported management surface.")
        if normalized_surface == SURFACE_MCP and tool.plugin_exposure == PLUGIN_NO:
            raise ManagementAuthorizationError(
                "Management operation is not exposed through MCP."
            )
        permission = management_permission(tool.permission)
        if permission is None or tool.operation_class not in permission.operation_classes:
            raise ManagementAuthorizationError("Management operation authorization is invalid.")
        if tool.permission.lower() not in actor.permissions:
            raise ManagementAuthorizationError(
                "Management permission '%s' is required." % tool.permission
            )

    def advertised_tool_names(
        self, *, actor: ManagementActor, surface: str
    ) -> tuple[str, ...]:
        normalized_surface = str(surface or "").strip().upper()
        names: list[str] = []
        for tool in MANAGEMENT_TOOLS:
            if tool.name not in self._ready:
                continue
            try:
                self._authorize(actor, tool, normalized_surface)
            except ManagementAuthorizationError:
                continue
            names.append(tool.name)
        return tuple(names)

    def mcp_descriptors(self, *, actor: ManagementActor) -> tuple[dict[str, Any], ...]:
        allowed = set(self.advertised_tool_names(actor=actor, surface=SURFACE_MCP))
        return tuple(
            descriptor
            for descriptor in mcp_management_descriptors()
            if descriptor["name"] in allowed
        )

    def invoke(
        self,
        *,
        name: str,
        arguments: Mapping[str, Any],
        actor: ManagementActor,
        surface: str,
    ) -> dict[str, Any]:
        tool = management_tool(str(name or "").strip())
        if tool is None or tool.name not in self._ready:
            raise ControlPlaneError("Management operation is not implemented.")
        self._authorize(actor, tool, surface)
        data = _validate_input(tool, arguments)
        handler = getattr(self, "_invoke_" + tool.name)
        result = handler(actor, data)
        if not isinstance(result, dict):
            raise ControlPlaneError("Management operation returned an invalid result.")
        return result

    def _invoke_drlink_inventory_list(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.list_inventory(
                data.get("resource_type", ""),
                query=data.get("query"),
                cursor=data.get("cursor"),
                limit=data.get("limit"),
            ).as_dict()

    def _invoke_drlink_inventory_get(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.get_inventory(data["resource_type"], data["resource"])

    def _invoke_drlink_health(self, actor: ManagementActor, data: dict) -> dict:
        del actor, data
        with ManagementQueryService(self.root) as service:
            return service.health()

    def _invoke_drlink_access_hygiene(self, actor: ManagementActor, data: dict) -> dict:
        del actor, data
        with ManagementQueryService(self.root) as service:
            return service.access_hygiene()

    def _invoke_drlink_diagnose_connection(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.connection_diagnosis(
                plane=data["plane"],
                source=data.get("source"),
                destination=data.get("destination"),
                service=data.get("service"),
                permission=data.get("permission"),
            )

    def _invoke_drlink_policy_test(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.policy_test(
                plane=data["plane"],
                source=data["source"],
                destination=data["destination"],
                service=data.get("service"),
                permission=data.get("permission"),
                path=data.get("path"),
            )

    def _invoke_drlink_audit_query(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.audit_query(
                start=data.get("start"),
                end=data.get("end"),
                category=data.get("category"),
                event_type=data.get("event_type"),
                actor=data.get("actor"),
                resource=data.get("resource"),
                result=data.get("result"),
                correlation=data.get("correlation"),
                cursor=data.get("cursor"),
                limit=data.get("limit"),
            ).as_dict()

    def _invoke_drlink_live_access(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.live_access(
                plane=data["plane"],
                resource_type=data.get("resource_type"),
                resource=data.get("resource"),
                cursor=data.get("cursor"),
                limit=data.get("limit"),
            )

    def _invoke_drlink_job_list(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            return service.job_list(
                cursor=data.get("cursor"),
                limit=data.get("limit"),
                status=data.get("status"),
                job_type=data.get("job_type"),
            ).as_dict()

    def _invoke_drlink_job_get(self, actor: ManagementActor, data: dict) -> dict:
        del actor
        with ManagementQueryService(self.root) as service:
            detail = service.job_get(data["job_id"])
            if detail.get("job_type") == "agent-update-rollout":
                from drlink_v30_jobs import rollout_progress_for_query
                detail["rollout_progress"] = rollout_progress_for_query(
                    service.conn, detail["id"], detail["targets"],
                    detail["target_count"],
                )
            return detail

    def _invoke_drlink_diagnostic_job_start(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        from drlink_v30_jobs import ManagementJobEngine

        job_type = str(data.get("job_type") or "").strip().lower()
        if job_type not in ("doctor", "refresh", "version-check", "support-bundle"):
            raise ControlPlaneError(
                "Diagnostic Job type must be doctor, refresh, version-check, or support-bundle."
            )
        with ManagementQueryService(self.root) as service:
            selection = service.resolve_management_job_targets(
                resource_type=data.get("resource_type"),
                resource=data.get("resource"),
            )
        payload = {
            "job_type": job_type,
            "resource_display": selection["resource_display"],
        }
        if job_type == "version-check":
            identity = ManagementSystemService(self.root)._read_identity()
            payload.update(
                {
                    "target_project_version": str(
                        identity.get("project_version") or "unknown"
                    ),
                    "target_relay_engine_version": str(
                        identity.get("relay_engine_version") or "unknown"
                    ),
                    "target_release_channel": str(
                        identity.get("channel") or "unknown"
                    ),
                }
            )
        with ManagementJobEngine(self.root) as engine:
            job = engine.enqueue(
                job_type=job_type,
                targets=selection["targets"],
                requested_by=actor.actor_id,
                resource_type=selection["resource_type"],
                resource_ref=selection["resource_ref"],
                payload=payload,
            )
        return {
            "job": job,
            "selection": {
                key: selection[key]
                for key in (
                    "resource_type",
                    "resource_ref",
                    "resource_display",
                    "target_count",
                )
            },
        }

    def rollout_preview(
        self, *, actor: ManagementActor, targets: list[str],
        artifact: dict[str, Any], canary_targets: list[str] | None = None,
        wave_size: int = 10, failure_threshold_percent: int = 0,
    ) -> dict[str, Any]:
        """Read-only bounded preview; never grants update authority or starts work."""
        from drlink_v30_jobs import ManagementJobEngine

        self._require_web_role(actor, "Admin")
        if "management-update" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-update is required to preview Agent rollouts."
            )
        with ManagementJobEngine(self.root) as engine:
            return engine.preview_rollout(
                targets=targets, requested_by=actor.actor_id,
                artifact=artifact, canary_targets=canary_targets or (),
                wave_size=wave_size,
                failure_threshold_percent=failure_threshold_percent,
            )

    def _invoke_drlink_agent_update_rollout_start(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        # The 3.0 preview is intentionally NOT_VERIFIED. No public Apply is
        # authorized until immutable artifact qualification and the canonical
        # Agent updater/rollback have passed exact-HEAD real Agent acceptance.
        # Do not allow a direct API invocation to bypass that safety gate.
        self._require_web_role(actor, "Admin")
        if "management-update" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-update is required for Managed Agent rollouts."
            )
        raise ControlPlaneError(
            "Managed Agent rollout Apply is unavailable: artifact provenance, "
            "Agent update and rollback are not qualified."
        )
        # No rollout Job may be created by this public API while unqualified.

    def rollout_control(
        self, job_id: str, *, actor: ManagementActor, action: str
    ) -> dict[str, Any]:
        """Require dedicated Admin authority for staged rollout control."""
        self._require_web_role(actor, "Admin")
        if "management-update" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-update is required to control Agent rollouts."
            )
        from drlink_v30_jobs import ManagementJobEngine

        with ManagementJobEngine(self.root) as engine:
            return engine.rollout_control(job_id, action=action)

    def job_cancel(
        self, job_id: str, *, actor: ManagementActor
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if "management-job-run" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-job-run is required to cancel Management Jobs."
            )
        from drlink_v30_jobs import ManagementJobEngine, ROLLOUT_JOB_TYPE

        with ManagementJobEngine(self.root) as engine:
            job = engine.get(job_id)
            if job["job_type"] == ROLLOUT_JOB_TYPE:
                self._require_web_role(actor, "Admin")
                if "management-update" not in actor.permissions:
                    raise ManagementAuthorizationError(
                        "management-update is required to cancel Agent rollouts."
                    )
            return engine.cancel(job_id)

    @staticmethod
    def _require_web_role(actor: ManagementActor, *roles: str) -> str:
        role = str(actor.role or "").strip().lower()
        allowed = {str(item).strip().lower() for item in roles}
        if role not in allowed:
            raise ManagementAuthorizationError(
                "This Web management operation requires role: %s." % ", ".join(sorted(roles))
            )
        return role

    def temporary_access_request_create(
        self, *, actor: ManagementActor, plane: str, rule: str,
        purpose: str, duration_seconds: int,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if REQUEST_PERMISSION not in actor.permissions:
            raise ManagementAuthorizationError("management-temporary-access is required.")
        with TemporaryAccessRequestService(self.root) as service:
            return service.create(
                actor_id=actor.actor_id, role=actor.role, permissions=actor.permissions,
                plane=plane, rule=rule, purpose=purpose,
                duration_seconds=duration_seconds,
            )

    def temporary_access_request_list(
        self, *, actor: ManagementActor, status: str = "", limit: int = 50,
        cursor: str = "",
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if REQUEST_PERMISSION not in actor.permissions:
            raise ManagementAuthorizationError("management-temporary-access is required.")
        with TemporaryAccessRequestService(self.root) as service:
            return service.list(
                actor_id=actor.actor_id, role=actor.role, permissions=actor.permissions,
                status=status, limit=limit, cursor=cursor,
            )

    def temporary_access_request_get(
        self, request_id: str, *, actor: ManagementActor,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if REQUEST_PERMISSION not in actor.permissions:
            raise ManagementAuthorizationError("management-temporary-access is required.")
        with TemporaryAccessRequestService(self.root) as service:
            return service.get(
                request_id, actor_id=actor.actor_id, role=actor.role,
                permissions=actor.permissions,
            )

    def temporary_access_request_review(
        self, request_id: str, *, actor: ManagementActor, decision: str,
        approved_duration_seconds: Optional[int], reason: str, row_version: int,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if REVIEW_PERMISSION not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-access-request-review is required."
            )
        with TemporaryAccessRequestService(self.root) as service:
            return service.review(
                request_id, actor_id=actor.actor_id, role=actor.role,
                permissions=actor.permissions, decision=decision,
                approved_duration_seconds=approved_duration_seconds,
                reason=reason, row_version=row_version,
            )

    def temporary_access_request_revoke(
        self, request_id: str, *, actor: ManagementActor, row_version: int,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if REQUEST_PERMISSION not in actor.permissions:
            raise ManagementAuthorizationError("management-temporary-access is required.")
        with TemporaryAccessRequestService(self.root) as service:
            return service.revoke(
                request_id, actor_id=actor.actor_id, role=actor.role,
                permissions=actor.permissions, row_version=row_version,
            )

    def policy_decision_trace(
        self,
        *,
        actor: ManagementActor,
        plane: str,
        source: str,
        destination: str,
        service: str = "",
        permission: str = "",
        path: str = "",
    ) -> dict[str, Any]:
        if "management-policy-test" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-policy-test is required for Decision Trace."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        with PolicySafetyService.open_read_only(self.root) as safety:
            return safety.decision_trace(
                plane=plane,
                source=source,
                destination=destination,
                service=service,
                permission=permission,
                path=path,
            )

    def policy_effective_access_graph(
        self,
        *,
        actor: ManagementActor,
        plane: str = "",
    ) -> dict[str, Any]:
        if "management-policy-test" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-policy-test is required for Effective Access Graph."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        planes = [str(plane).strip().lower()] if str(plane or "").strip() else None
        with PolicySafetyService.open_read_only(self.root) as safety:
            return safety.effective_access_graph(planes=planes)

    def policy_regression_list(self, *, actor: ManagementActor) -> dict[str, Any]:
        if "management-policy-test" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-policy-test is required for Policy Regression Tests."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        with PolicySafetyService.open_read_only(self.root) as safety:
            return safety.list_tests()

    def policy_regression_run(
        self,
        *,
        actor: ManagementActor,
        required_only: bool = False,
    ) -> dict[str, Any]:
        if "management-policy-test" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-policy-test is required for Policy Regression Tests."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        with PolicySafetyService.open_read_only(self.root) as safety:
            return safety.run_tests(required_only=required_only)

    def policy_regression_preview(
        self,
        *,
        actor: ManagementActor,
        operation: str,
        definition: dict[str, Any],
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required to change Policy Regression Tests."
            )
        with PolicySafetyService(self.root) as safety:
            return safety.preview_definition(
                actor_id=actor.actor_id,
                operation=operation,
                definition=definition,
            )

    def policy_regression_apply(
        self,
        *,
        actor: ManagementActor,
        change_plan_id: str,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required to change Policy Regression Tests."
            )
        with PolicySafetyService(self.root) as safety:
            return safety.apply_definition(
                actor_id=actor.actor_id,
                change_plan_id=change_plan_id,
                confirmation=confirmation,
            )

    def fleet_metadata_preview(
        self,
        *,
        actor: ManagementActor,
        resource_type: str,
        resource: str,
        changes: dict[str, Any],
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for Fleet metadata changes."
            )
        with GuidedChangeService(self.root) as service:
            return service.preview_fleet_metadata(
                actor_id=actor.actor_id,
                resource_type=resource_type,
                resource=resource,
                changes=changes,
            )

    def fleet_metadata_apply(
        self,
        *,
        actor: ManagementActor,
        change_plan_id: str,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for Fleet metadata changes."
            )
        with GuidedChangeService(self.root) as service:
            return service.apply_fleet_metadata(
                actor_id=actor.actor_id,
                change_plan_id=change_plan_id,
                confirmation=confirmation,
            )

    def managed_host_admission_preview(
        self, *, host: str, operation: str, actor: ManagementActor,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-host-approve" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-host-approve is required to change Managed Host admission."
            )
        with ManagedHostAdmissionService(self.root) as service:
            return service.preview(
                actor_id=actor.actor_id, host=host, operation=operation,
            )

    def managed_host_admission_apply(
        self, *, change_plan_id: str, confirmation: str, actor: ManagementActor,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-host-approve" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-host-approve is required to change Managed Host admission."
            )
        with ManagedHostAdmissionService(self.root) as service:
            return service.apply(
                actor_id=actor.actor_id,
                change_plan_id=change_plan_id,
                confirmation=confirmation,
            )

    def managed_host_lifecycle_preview(
        self,
        *,
        host: str,
        operation: str,
        actor: ManagementActor,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for Managed Host lifecycle."
            )
        with ManagedHostLifecycleService(self.root) as service:
            return service.preview(
                actor_id=actor.actor_id,
                host=host,
                operation=operation,
            )

    def managed_host_lifecycle_apply(
        self,
        *,
        change_plan_id: str,
        confirmation: str,
        actor: ManagementActor,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for Managed Host lifecycle."
            )
        with ManagedHostLifecycleService(self.root) as service:
            return service.apply(
                actor_id=actor.actor_id,
                change_plan_id=change_plan_id,
                confirmation=confirmation,
            )

    def system_status(self, *, actor: ManagementActor) -> dict[str, Any]:
        if "management-read" not in actor.permissions:
            raise ManagementAuthorizationError("management-read is required for system status.")
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementSystemService(self.root).status()

    def certificate_preflight(self, *, actor: ManagementActor) -> dict[str, Any]:
        if "management-diagnose" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-diagnose is required for certificate preflight."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementSystemService(self.root).certificate_preflight()

    def certificate_configure(
        self,
        settings: dict[str, Any],
        *,
        actor: ManagementActor,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for certificate configuration."
            )
        if str(confirmation or "").strip().upper() != "APPLY":
            raise ControlPlaneError(
                "Certificate configuration requires explicit confirmation 'APPLY'."
            )
        return ManagementSystemService(self.root).certificate_configure(
            settings,
            actor_id=actor.actor_id,
        )

    def certificate_issue(
        self,
        *,
        actor: ManagementActor,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for certificate issuance."
            )
        if str(confirmation or "").strip().upper() != "ISSUE":
            raise ControlPlaneError(
                "Certificate issuance requires explicit confirmation 'ISSUE'."
            )
        return ManagementSystemService(self.root).certificate_issue(
            actor_id=actor.actor_id
        )

    def certificate_import(
        self,
        *,
        actor: ManagementActor,
        cert_pem: str,
        key_pem: str,
        chain_pem: str,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for certificate import."
            )
        if str(confirmation or "").strip().upper() != "IMPORT":
            raise ControlPlaneError(
                "Certificate import requires explicit confirmation 'IMPORT'."
            )
        return ManagementSystemService(self.root).certificate_import(
            cert_pem=cert_pem,
            key_pem=key_pem,
            chain_pem=chain_pem,
            actor_id=actor.actor_id,
        )

    def certificate_renew(
        self,
        *,
        actor: ManagementActor,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for certificate renewal."
            )
        if str(confirmation or "").strip().upper() != "RENEW":
            raise ControlPlaneError(
                "Certificate renewal requires explicit confirmation 'RENEW'."
            )
        return ManagementSystemService(self.root).certificate_renew(
            actor_id=actor.actor_id
        )

    def update_check(
        self,
        target: str,
        *,
        actor: ManagementActor,
    ) -> dict[str, Any]:
        if "management-diagnose" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-diagnose is required for update checks."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementSystemService(self.root).update_check(target)

    def update_product_apply(
        self,
        *,
        actor: ManagementActor,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for product update."
            )
        if str(confirmation or "").strip().upper() != "UPDATE PRODUCT":
            raise ControlPlaneError(
                "Product update requires explicit confirmation 'UPDATE PRODUCT'."
            )
        return ManagementSystemService(self.root).update_product_apply(
            actor_id=actor.actor_id
        )

    def update_product_status(
        self,
        job_id: str,
        *,
        actor: ManagementActor,
    ) -> dict[str, Any]:
        if "management-diagnose" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-diagnose is required for product update status."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementSystemService(self.root).update_product_status(job_id)

    def update_engine_apply(
        self,
        *,
        actor: ManagementActor,
        confirmation: str,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for Relay Engine update."
            )
        if str(confirmation or "").strip().upper() != "UPDATE ENGINE":
            raise ControlPlaneError(
                "Relay Engine update requires explicit confirmation 'UPDATE ENGINE'."
            )
        return ManagementSystemService(self.root).update_engine_apply(
            actor_id=actor.actor_id
        )

    def backup_validate(self, path: str, *, actor: ManagementActor) -> dict[str, Any]:
        if "management-diagnose" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-diagnose is required for backup validation."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementSystemService(self.root).backup_validate(path)

    def backup_create(self, *, actor: ManagementActor) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for backup creation."
            )
        return ManagementSystemService(self.root).backup_create(
            actor_id=actor.actor_id
        )

    def restore_apply(
        self,
        path: str,
        *,
        confirmation: str,
        actor: ManagementActor,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-recovery" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-recovery is required for restore."
            )
        return ManagementSystemService(self.root).restore_apply(
            path,
            actor_id=actor.actor_id,
            confirmation=confirmation,
        )

    def audit_retention_status(
        self, *, actor: ManagementActor
    ) -> dict[str, Any]:
        if "management-read" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-read is required for Audit retention status."
            )
        return ManagementSystemService(self.root).audit_retention_status()

    def audit_retention_configure(
        self,
        *,
        actor: ManagementActor,
        control_days: int,
        access_days: int,
        max_events: int,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required for Audit retention configuration."
            )
        return ManagementSystemService(self.root).audit_retention_configure(
            control_days=control_days,
            access_days=access_days,
            max_events=max_events,
            actor_id=actor.actor_id,
            interface="WEB",
        )

    def audit_retention_run(
        self, *, actor: ManagementActor
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-config is required to run Audit retention."
            )
        return ManagementSystemService(self.root).audit_retention_run(
            actor_id=actor.actor_id,
            interface="WEB",
        )

    def audit_export_create(
        self,
        *,
        actor: ManagementActor,
        filters: dict[str, Any],
    ) -> dict[str, Any]:
        if "management-read" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-read is required for Audit export."
            )
        return ManagementSystemService(self.root).audit_export_create(
            filters=filters,
            actor_id=actor.actor_id,
            interface="WEB",
        )

    def inventory_export_create(
        self, *, actor: ManagementActor
    ) -> dict[str, Any]:
        if "management-read" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-read is required for inventory export."
            )
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementSystemService(self.root).inventory_export_create(
            actor_id=actor.actor_id
        )

    def support_bundle_create(self, *, actor: ManagementActor) -> dict[str, Any]:
        self._require_web_role(actor, "Admin", "Operator")
        if "management-job-run" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-job-run is required for support-bundle generation."
            )
        return ManagementSystemService(self.root).support_bundle_create(
            actor_id=actor.actor_id
        )

    def enrollment_issue_manual(
        self,
        *,
        actor: ManagementActor,
        platform: str,
        ttl_seconds: Optional[int] = None,
        label: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError("management-config is required for enrollment issuance.")
        return ManagementEnrollmentService(self.root).issue_manual(
            platform=platform,
            ttl_seconds=ttl_seconds,
            label=label,
            note=note,
            actor_id=actor.actor_id,
        )

    def enrollment_list(self, *, actor: ManagementActor, limit: int = 50) -> dict[str, Any]:
        if "management-read" not in actor.permissions:
            raise ManagementAuthorizationError("management-read is required for enrollment status.")
        self._require_web_role(actor, "Admin", "Operator", "Read Only")
        return ManagementEnrollmentService(self.root).list_enrollments(limit=limit)

    def enrollment_issue_zero_touch(
        self,
        *,
        actor: ManagementActor,
        platform: str,
        ttl_seconds: Optional[int] = None,
        label: str = "",
        note: str = "",
        pre_approved: bool = False,
    ) -> dict[str, Any]:
        self._require_web_role(actor, "Admin")
        if "management-config" not in actor.permissions:
            raise ManagementAuthorizationError("management-config is required for enrollment issuance.")
        if type(pre_approved) is not bool:
            raise ControlPlaneError("Pre-approve this enrollment must be boolean.")
        if pre_approved and "management-host-approve" not in actor.permissions:
            raise ManagementAuthorizationError(
                "management-host-approve is required for pre-approved enrollment."
            )
        return ManagementEnrollmentService(self.root).issue_zero_touch(
            platform=platform,
            ttl_seconds=ttl_seconds,
            label=label,
            note=note,
            actor_id=actor.actor_id,
            pre_approved=pre_approved,
        )

    @staticmethod
    def _draft_authority(actor: ManagementActor) -> str:
        role = str(actor.role or "").strip().lower()
        if role == "admin":
            if "management-config" not in actor.permissions:
                raise ManagementAuthorizationError("Admin Draft authority requires management-config.")
            return DRAFT_ADMIN
        if role == "operator":
            if "management-config" not in actor.permissions:
                raise ManagementAuthorizationError("Operator Draft authority requires management-config.")
            return DRAFT_OPERATE
        if role == "read only":
            if "management-read" not in actor.permissions:
                raise ManagementAuthorizationError("Read Only Draft authority requires management-read.")
            return DRAFT_OBSERVE
        raise ManagementAuthorizationError("Draft Workspace requires a trusted Web operator role.")

    def draft_list(self, *, actor: ManagementActor, limit: int = 50) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        del authority
        with ManagementDraftService(self.root) as service:
            return {"items": service.list(actor_id=actor.actor_id, limit=limit)}

    def draft_get(self, draft_id: str, *, actor: ManagementActor) -> dict[str, Any]:
        self._draft_authority(actor)
        with ManagementDraftService(self.root) as service:
            return service.get(draft_id, actor_id=actor.actor_id)

    def draft_export(self, draft_id: str, *, actor: ManagementActor) -> dict[str, Any]:
        self._draft_authority(actor)
        with ManagementDraftService(self.root) as service:
            return {
                "draft_id": draft_id,
                "bundle_text": service.export(draft_id, actor_id=actor.actor_id),
            }

    def draft_create(self, *, actor: ManagementActor, bundle_text: str) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        if authority == DRAFT_OBSERVE:
            raise ManagementAuthorizationError("Read Only authority cannot create a Draft.")
        with ManagementDraftService(self.root) as service:
            return service.create(actor_id=actor.actor_id, bundle_text=bundle_text)

    def draft_update(
        self, draft_id: str, *, actor: ManagementActor, bundle_text: str
    ) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        if authority == DRAFT_OBSERVE:
            raise ManagementAuthorizationError("Read Only authority cannot update a Draft.")
        with ManagementDraftService(self.root) as service:
            return service.update(draft_id, actor_id=actor.actor_id, bundle_text=bundle_text)

    def draft_test(self, draft_id: str, *, actor: ManagementActor) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        if authority == DRAFT_OBSERVE:
            raise ManagementAuthorizationError("Read Only authority cannot test a mutable Draft.")
        with ManagementDraftService(self.root) as service:
            return service.test_bundle(
                draft_id, actor_id=actor.actor_id, authority=authority
            )

    def draft_diff(self, draft_id: str, *, actor: ManagementActor) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        if authority == DRAFT_OBSERVE:
            raise ManagementAuthorizationError("Read Only authority cannot diff a mutable Draft.")
        with ManagementDraftService(self.root) as service:
            return service.diff(
                draft_id, actor_id=actor.actor_id, authority=authority
            )

    def draft_preview(self, draft_id: str, *, actor: ManagementActor) -> dict[str, Any]:
        return self.draft_diff(draft_id, actor=actor)

    def configuration_export(self, *, actor: ManagementActor) -> dict[str, Any]:
        self._draft_authority(actor)
        with ManagementDraftService(self.root) as service:
            return {
                "bundle_text": service.export_current_configuration(),
                "redacted": True,
                "authoritative_mutation": False,
            }

    def draft_apply(
        self,
        draft_id: str,
        *,
        actor: ManagementActor,
        change_plan_id: str,
        confirmation: str,
    ) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        with ManagementDraftService(self.root) as service:
            return service.apply(
                draft_id,
                actor_id=actor.actor_id,
                authority=authority,
                change_plan_id=change_plan_id,
                confirmation=confirmation,
            )

    def draft_cancel(self, draft_id: str, *, actor: ManagementActor) -> dict[str, Any]:
        authority = self._draft_authority(actor)
        if authority == DRAFT_OBSERVE:
            raise ManagementAuthorizationError("Read Only authority cannot cancel a Draft.")
        with ManagementDraftService(self.root) as service:
            return service.cancel(draft_id, actor_id=actor.actor_id)

    def _invoke_drlink_guided_change_preview(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with GuidedChangeService(self.root) as service:
            return service.preview_guided_change(
                actor_id=actor.actor_id,
                change_type=data["change_type"],
                payload=dict(data["payload"]),
            )

    def _invoke_drlink_guided_change_apply(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with GuidedChangeService(self.root) as service:
            return service.apply_guided_change(
                actor_id=actor.actor_id,
                change_plan_id=data["change_plan_id"],
                confirmation=data["confirmation"],
            )

    def _invoke_drlink_remote_service_preview(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementRemoteServiceService(self.root) as service:
            return service.preview(
                actor_id=actor.actor_id,
                owner=data["owner"],
                name=data["name"],
                operation=data["operation"],
                destination=data.get("destination"),
                service=data.get("service"),
                enabled=data.get("enabled"),
            )

    def _invoke_drlink_remote_service_apply(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementRemoteServiceService(self.root) as service:
            return service.apply(
                actor_id=actor.actor_id,
                change_plan_id=data["change_plan_id"],
                confirmation=data["confirmation"],
            )

    def _invoke_drlink_temporary_access_preview(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementChangeService(self.root) as service:
            return service.preview_temporary_access(
                actor_id=actor.actor_id,
                plane=data["plane"],
                rule=data["rule"],
                operation=data["operation"],
                expires_at=data.get("expires_at"),
            )

    def _invoke_drlink_temporary_access_apply(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementChangeService(self.root) as service:
            return service.apply_temporary_access(
                actor_id=actor.actor_id,
                change_plan_id=data["change_plan_id"],
                confirmation=data["confirmation"],
            )

    def _invoke_drlink_emergency_cutoff_preview(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementChangeService(self.root) as service:
            return service.preview_emergency_cutoff(
                actor_id=actor.actor_id,
                plane=data["plane"],
                scope_kind=data["scope_kind"],
                scope_ref=data.get("scope_ref"),
                operation=data.get("operation", "apply"),
                reason=data.get("reason", ""),
            )

    def _invoke_drlink_emergency_cutoff_apply(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementChangeService(self.root) as service:
            return service.apply_emergency_cutoff(
                actor_id=actor.actor_id,
                change_plan_id=data["change_plan_id"],
                confirmation=data["confirmation"],
                expected_operation="apply",
            )

    def _invoke_drlink_emergency_cutoff_clear(
        self, actor: ManagementActor, data: dict
    ) -> dict:
        with ManagementChangeService(self.root) as service:
            return service.apply_emergency_cutoff(
                actor_id=actor.actor_id,
                change_plan_id=data["change_plan_id"],
                confirmation=data["confirmation"],
                expected_operation="clear",
            )

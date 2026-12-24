#!/usr/bin/env python3
"""Optional Data Relay Link 3.0 read-only Web Management service."""
from __future__ import annotations

import argparse
import io
import ipaddress
import json
import mimetypes
import os
import pwd
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from copy import deepcopy
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse

from drlink_console_frontend import PEER_HEADER, TLS_HEADER
from drlink_control_db import ControlPlaneError
from drlink_foundation_security import (
    FoundationIngressDecision, FoundationManagementPolicy,
    foundation_authorize_management, foundation_canonical_network,
    foundation_resolve_web_source,
)
from drlink_management_core import ManagementActor, ManagementAuthorizationError
from drlink_management_service import ManagementQueryService
from drlink_web_connectivity import collect_link_connectivity
from drlink_web_config_history import compare_product_revisions
from drlink_web_management_policy import load_management_ingress
from drlink_management_web_adapter import ManagementWebApiAdapter
from drlink_web_auth import ROLE_ADMIN, WebAuthService, WebMfaEnrollmentChallenge, WebMfaLoginChallenge, WebPrincipal

DEFAULT_WEB_LISTEN = "127.0.0.1"
DEFAULT_WEB_PORT = 8741
SESSION_COOKIE = "drlink_session"
MAX_REQUEST_BYTES = 64 * 1024
WEB_API_PREFIX = "/api/v1"
ADMIN_WEB_INGRESS_STATUS_PATH = "/api/v1/admin/management-ingress/status"
ADMIN_CONNECTIVITY_STATUS_PATH = "/api/v1/system/connectivity"
ADMIN_CONFIG_HISTORY_PATH = "/api/v1/system/configuration/history"

CSP = (
    "default-src 'self'; "
    "script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


def _is_loopback(host: str) -> bool:
    value = str(host or "").strip().lower()
    if value in ("localhost", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def validate_web_bind(
    listen: str,
    *,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
) -> None:
    if _is_loopback(listen):
        return
    if not str(tls_cert or "").strip() or not str(tls_key or "").strip():
        raise ControlPlaneError(
            "Remote drlink-web bind requires an explicit TLS certificate and key."
        )
    if not Path(str(tls_cert)).is_file() or not Path(str(tls_key)).is_file():
        raise ControlPlaneError("Remote drlink-web TLS certificate/key is unavailable.")


def _int_arg(value: Optional[str], default: int, *, low: int = 1, high: int = 200) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ControlPlaneError("Invalid integer request parameter.") from exc
    if parsed < low or parsed > high:
        raise ControlPlaneError(
            "Request parameter must be between %d and %d." % (low, high)
        )
    return parsed


class WebApplication:
    """HTTP-independent routing target used by the server and tests."""

    def __init__(
        self,
        root: Optional[str] = None,
        *,
        static_root: Optional[str] = None,
        secure_cookie: bool = False,
        management_acl: FoundationManagementPolicy | None = FoundationManagementPolicy(),
        trusted_proxy_cidrs: tuple[str, ...] = (),
    ):
        self.root = root
        self.static_root = Path(
            static_root
            or (
                Path(root) / "usr/local/share/drlink-web"
                if root and str(root) not in ("", "/")
                else Path("/usr/local/share/drlink-web")
            )
        )
        self.secure_cookie = bool(secure_cookie)
        if management_acl is not None and not isinstance(
            management_acl, FoundationManagementPolicy
        ):
            raise ValueError("invalid management ingress policy")
        if type(trusted_proxy_cidrs) is not tuple or any(
            type(item) is not str for item in trusted_proxy_cidrs
        ):
            raise ValueError("invalid trusted proxy CIDRs")
        # Only the product installer/backend may inject this immutable policy.
        # None fails closed; the fresh-install default is explicitly OFF.
        self._management_acl = management_acl
        self._trusted_proxy_cidrs = tuple(
            foundation_canonical_network(cidr) for cidr in trusted_proxy_cidrs
        )
        # Single-flight, short-lived read-only probe evidence. An Admin-only
        # status GET must not spawn unbounded DNS/time subprocesses.
        self._connectivity_lock = threading.Lock()
        self._connectivity_snapshot: tuple[float, dict[str, Any]] | None = None
        self.auth = WebAuthService(root)
        self.adapter = ManagementWebApiAdapter(root)
        self._restore_lock = threading.RLock()
        self._restore_in_progress = False

    @property
    def web_ingress_active(self) -> bool:
        """Strict header validation applies only to enforced Web policy."""
        return self._management_acl is None or self._management_acl.web.enabled

    def authorize_web_ingress(
        self,
        direct_peer: str | None,
        x_forwarded_for: str | None = None,
        *,
        now: int | None = None,
    ) -> FoundationIngressDecision:
        """Check an actual Web peer through pinned Foundation, not FRP ACL.

        Direct socket peer is authoritative unless a trusted product-owned
        reverse proxy is explicitly configured. No request may set policy.
        """
        return foundation_authorize_management(
            self._management_acl, "web",
            direct_peer=direct_peer,
            x_forwarded_for=x_forwarded_for,
            trusted_proxy_cidrs=self._trusted_proxy_cidrs,
            now=now,
        )

    def effective_source(self, direct_peer: str, x_forwarded_for: str | None) -> str:
        """Address that login throttling and sessions are bound to.

        Behind a trusted proxy this is the client, not the proxy: otherwise one
        client's failed sign-ins would lock out every user of that proxy.
        """
        return foundation_resolve_web_source(
            direct_peer, x_forwarded_for,
            trusted_proxy_cidrs=self._trusted_proxy_cidrs,
        ) or direct_peer

    def connectivity_status(self) -> dict[str, Any]:
        """One 30-second product snapshot at a time; never cache exceptions."""
        with self._connectivity_lock:
            now = time.monotonic()
            cached = self._connectivity_snapshot
            if cached is not None and 0 <= now - cached[0] < 30:
                return deepcopy(cached[1])
            observed = collect_link_connectivity(self.root)
            self._connectivity_snapshot = (time.monotonic(), observed)
            return deepcopy(observed)

    def management_ingress_status(self) -> dict[str, Any]:
        """Actual startup policy status only; no raw CIDRs or secrets."""
        source = self._management_acl
        web = None if source is None else source.web
        return {
            "web": {
                "status": (
                    "UNAVAILABLE" if web is None
                    else "ENABLED" if web.enabled else "DISABLED"
                ),
                "policy_revision": (web.revision or None) if web is not None else None,
                "source_count": len(web.sources) if web is not None else 0,
                "trusted_proxy_count": len(self._trusted_proxy_cidrs),
                "surfaces": ["static_ui", "login", "management_api", "automation_api", "health"],
            },
            "ssh_host": {"status": "UNAVAILABLE", "enforcement_supported": False},
            "apply_available": False,
            "configuration_mutation_supported": False,
        }

    def close(self) -> None:
        self.auth.close()

    @staticmethod
    def _actor(principal: WebPrincipal) -> ManagementActor:
        return ManagementActor.authenticated(
            "web:%s" % principal.operator_id,
            principal.permissions,
            role=principal.role,
        )

    def authenticate(
        self,
        body: dict[str, Any],
        *,
        source_addr: str,
        user_agent: str,
    ) -> dict[str, Any]:
        issued = self.auth.authenticate(
            username=str(body.get("username") or ""),
            password=str(body.get("password") or ""),
            totp_value=str(body.get("totp") or ""),
            recovery_code=str(body.get("recovery_code") or ""),
            source_addr=source_addr,
            user_agent=user_agent,
        )
        if isinstance(issued, WebMfaEnrollmentChallenge):
            return {
                "mfa_setup_required": True,
                "enrollment_token": issued.enrollment_token,
                "totp_secret": issued.totp_secret,
                "otpauth_uri": issued.otpauth_uri,
                "expires_at": issued.expires_at,
                "operator": {
                    "id": issued.operator_id,
                    "username": issued.username,
                    "role": issued.role,
                },
            }
        return self._session_payload(issued)

    def begin_password_login(
        self, body: dict[str, Any], *, source_addr: str, user_agent: str,
    ) -> dict[str, Any]:
        """Password-first route, no authenticated cookie before enrolled MFA."""
        issued = self.auth.begin_password_login(
            username=str(body.get("username") or ""),
            password=str(body.get("password") or ""),
            source_addr=source_addr, user_agent=user_agent,
        )
        if isinstance(issued, WebMfaLoginChallenge):
            return {
                "mfa_challenge_required": True,
                "challenge_token": issued.challenge_token,
                "expires_at": issued.expires_at,
            }
        if isinstance(issued, WebMfaEnrollmentChallenge):
            return {
                "mfa_setup_required": True,
                "enrollment_token": issued.enrollment_token,
                "totp_secret": issued.totp_secret,
                "otpauth_uri": issued.otpauth_uri,
                "expires_at": issued.expires_at,
                "operator": {
                    "id": issued.operator_id,
                    "username": issued.username,
                    "role": issued.role,
                },
            }
        return self._session_payload(issued)

    def complete_password_login(
        self, body: dict[str, Any], *, source_addr: str, user_agent: str,
    ) -> dict[str, Any]:
        issued = self.auth.complete_password_login(
            challenge_token=str(body.get("challenge_token") or ""),
            totp_value=str(body.get("totp") or ""),
            recovery_code=str(body.get("recovery_code") or ""),
            source_addr=source_addr, user_agent=user_agent,
        )
        return self._session_payload(issued)

    def cancel_password_login(self, body: dict[str, Any]) -> dict[str, Any]:
        return {
            "cancelled": self.auth.cancel_password_login(
                str(body.get("challenge_token") or ""),
            )
        }

    @staticmethod
    def _session_payload(issued, *, recovery_codes: Optional[list[str]] = None) -> dict[str, Any]:
        payload = {
            "session_id": issued.session_id,
            "csrf_token": issued.csrf_token,
            "expires_at": issued.expires_at,
            "idle_expires_at": issued.idle_expires_at,
            "operator": {
                "id": issued.principal.operator_id,
                "username": issued.principal.username,
                "role": issued.principal.role,
            },
            "_session_token": issued.session_token,
        }
        if recovery_codes is not None:
            payload["recovery_codes"] = list(recovery_codes)
        return payload

    def cancel_mfa_enrollment(self, body: dict[str, Any]) -> dict[str, Any]:
        cancelled = self.auth.cancel_mfa_enrollment(
            str(body.get("enrollment_token") or "")
        )
        return {"cancelled": bool(cancelled)}

    def confirm_mfa_enrollment(
        self, body: dict[str, Any], *, source_addr: str, user_agent: str
    ) -> dict[str, Any]:
        issued, recovery_codes = self.auth.confirm_mfa_enrollment(
            enrollment_token=str(body.get("enrollment_token") or ""),
            totp_value=str(body.get("totp") or ""),
            source_addr=source_addr,
            user_agent=user_agent,
        )
        return self._session_payload(issued, recovery_codes=recovery_codes)

    def session_principal(
        self,
        token: str,
        *,
        csrf_token: Optional[str] = None,
        require_csrf: bool = False,
    ) -> Optional[WebPrincipal]:
        if self._restore_in_progress:
            return None
        return self.auth.validate_session(
            token,
            csrf_token=csrf_token,
            require_csrf=require_csrf,
        )

    def _restore_apply(
        self,
        *,
        actor: ManagementActor,
        path: str,
        confirmation: str,
    ) -> dict[str, Any]:
        if str(confirmation or "").strip().upper() != "RESTORE":
            raise ControlPlaneError(
                "Restore requires explicit confirmation 'RESTORE'."
            )
        with self._restore_lock:
            if self._restore_in_progress:
                raise ControlPlaneError("Restore is already in progress.")
            self._restore_in_progress = True
            auth_ready = False
            try:
                self.auth.close()
                result = self.adapter.restore_apply(
                    path,
                    confirmation=confirmation,
                    actor=actor,
                )
                self.auth = WebAuthService(self.root)
                auth_ready = True
                revoked = self.auth.revoke_all_sessions(
                    actor_id=actor.actor_id,
                    reason="restore",
                )
                return {
                    **result,
                    "web_sessions_revoked": revoked,
                    "web_reauth_required": True,
                }
            except Exception as restore_exc:
                if not auth_ready:
                    try:
                        self.auth = WebAuthService(self.root)
                        auth_ready = True
                    except Exception as auth_exc:
                        self._restore_in_progress = True
                        raise ControlPlaneError(
                            "Web authentication is unavailable after the recovery attempt. "
                            "Use local CLI recovery before retrying Web management."
                        ) from auth_exc
                raise restore_exc
            finally:
                self._restore_in_progress = not auth_ready

    def read_api(
        self,
        path: str,
        query: dict[str, list[str]],
        principal: WebPrincipal,
    ) -> dict[str, Any]:
        actor = self._actor(principal)
        if path == ADMIN_CONNECTIVITY_STATUS_PATH:
            if principal.role != ROLE_ADMIN or "management-diagnose" not in actor.permissions:
                raise ControlPlaneError("Administrator diagnosis permission required.")
            return self.connectivity_status()
        if path == ADMIN_CONFIG_HISTORY_PATH:
            if principal.role != ROLE_ADMIN or "management-diagnose" not in actor.permissions:
                raise ControlPlaneError("Administrator diagnosis permission required.")
            if set(query) != {"from_revision", "to_revision"} or any(
                len(query[name]) != 1 for name in ("from_revision", "to_revision")
            ):
                raise ControlPlaneError("Two explicit revision numbers are required.")
            return compare_product_revisions(
                self.root,
                query["from_revision"][0],
                query["to_revision"][0],
            )
        if path == ADMIN_WEB_INGRESS_STATUS_PATH:
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Administrator role required.")
            return self.management_ingress_status()
        if path == "/api/v1/session":
            return {
                "operator": {
                    "id": principal.operator_id,
                    "username": principal.username,
                    "role": principal.role,
                },
                "session_id": principal.session_id,
                # Same-origin authenticated session bootstrap. HTTP no-store
                # and HttpOnly/SameSite cookies remain enforced by the handler.
                "csrf_token": self.auth.session_csrf(principal.session_id),
            }
        if path == "/api/v1/overview":
            with ManagementQueryService(self.root) as service:
                return {
                    "overview": service.overview_summary(),
                    "attention": service.attention_summary(),
                }
        if path == "/api/v1/inventory":
            resource_type = _first(query, "resource_type")
            payload: dict[str, Any] = {"resource_type": resource_type}
            for key in ("cursor", "q"):
                value = _first(query, key)
                if value:
                    payload["query" if key == "q" else key] = value
            payload["limit"] = _int_arg(_first(query, "limit"), 50)
            return self.adapter.invoke(
                operation="drlink_inventory_list",
                payload=payload,
                actor=actor,
            )
        if path == "/api/v1/access-hygiene":
            with ManagementQueryService(self.root) as service:
                return service.access_hygiene()
        if path == "/api/v1/policies":
            with ManagementQueryService(self.root) as service:
                return service.policy_list(
                    plane=_first(query, "plane") or None,
                    limit=_int_arg(_first(query, "limit"), 50),
                    cursor=_first(query, "cursor") or None,
                )
        if path == "/api/v1/policy/graph":
            return self.adapter.policy_effective_access_graph(
                actor=actor,
                plane=_first(query, "plane"),
            )
        if path == "/api/v1/policy-tests":
            return self.adapter.policy_regression_list(actor=actor)
        if path == "/api/v1/objects-groups":
            with ManagementQueryService(self.root) as service:
                return service.inventory_snapshot(
                    (
                        "network-object",
                        "network-group",
                        "service-object",
                        "service-group",
                        "permission-object",
                        "permission-group",
                        "ai-identity",
                    ),
                    per_type_limit=_int_arg(_first(query, "limit"), 50, high=100),
                )
        if path == "/api/v1/search":
            with ManagementQueryService(self.root) as service:
                return service.global_search(
                    _first(query, "q"),
                    limit=_int_arg(_first(query, "limit"), 40, high=100),
                )
        if path == "/api/v1/versions":
            with ManagementQueryService(self.root) as service:
                return service.version_drift()
        if path == "/api/v1/audit/retention":
            return self.adapter.audit_retention_status(actor=actor)
        if path == "/api/v1/audit":
            payload = {}
            for key in (
                "start",
                "end",
                "category",
                "event_type",
                "actor",
                "resource",
                "result",
                "correlation_id",
                "cursor",
            ):
                value = _first(query, key)
                if value:
                    payload[key] = value
            payload["limit"] = _int_arg(_first(query, "limit"), 50)
            return self.adapter.invoke(
                operation="drlink_audit_query", payload=payload, actor=actor
            )
        if path == "/api/v1/revisions":
            with ManagementQueryService(self.root) as service:
                return service.revision_list(
                    cursor=_first(query, "cursor") or None,
                    limit=_int_arg(_first(query, "limit"), 50),
                ).as_dict()
        if path == "/api/v1/health":
            return self.adapter.invoke(
                operation="drlink_health", payload={}, actor=actor
            )
        if path == "/api/v1/live-access":
            payload: dict[str, Any] = {"plane": _first(query, "plane")}
            for key in ("resource_type", "resource", "cursor"):
                value = _first(query, key)
                if value:
                    payload[key] = value
            payload["limit"] = _int_arg(_first(query, "limit"), 50)
            return self.adapter.invoke(
                operation="drlink_live_access", payload=payload, actor=actor
            )
        if path == "/api/v1/emergency-cutoffs":
            with ManagementQueryService(self.root) as service:
                return service.active_cutoff_summary(
                    plane=_first(query, "plane") or None
                )
        if path == "/api/v1/doctor":
            with ManagementQueryService(self.root) as service:
                return service.doctor_summary()
        if path == "/api/v1/enrollments":
            return self.adapter.enrollment_list(
                actor=actor,
                limit=_int_arg(_first(query, "limit"), 50, high=100),
            )
        if path == "/api/v1/system/update/product/status":
            return self.adapter.update_product_status(
                _first(query, "job_id"),
                actor=actor,
            )
        if path == "/api/v1/system":
            return self.adapter.system_status(actor=actor)
        if path == "/api/v1/configuration/export":
            return self.adapter.configuration_export(actor=actor)
        if path == "/api/v1/drafts":
            return self.adapter.draft_list(
                actor=actor,
                limit=_int_arg(_first(query, "limit"), 50, high=50),
            )
        if path.startswith("/api/v1/drafts/"):
            suffix = path[len("/api/v1/drafts/") :]
            parts = [item for item in suffix.split("/") if item]
            if not parts:
                raise ControlPlaneError("Draft was not found.")
            draft_id = parts[0]
            if len(parts) == 1:
                return self.adapter.draft_get(draft_id, actor=actor)
            if len(parts) == 2 and parts[1] == "export":
                return self.adapter.draft_export(draft_id, actor=actor)
            raise ControlPlaneError("Web API route was not found.")
        if path == "/api/v1/temporary-access-requests":
            return self.adapter.temporary_access_request_list(
                actor=actor,
                status=_first(query, "status"),
                limit=_int_arg(_first(query, "limit"), 50, high=100),
                cursor=_first(query, "cursor"),
            )
        if path.startswith("/api/v1/temporary-access-requests/"):
            request_id = path[len("/api/v1/temporary-access-requests/") :].strip()
            if not request_id or "/" in request_id:
                raise ControlPlaneError("Temporary Access request was not found.")
            return self.adapter.temporary_access_request_get(request_id, actor=actor)
        if path == "/api/v1/jobs":
            payload: dict[str, Any] = {
                "limit": _int_arg(_first(query, "limit"), 50)
            }
            for key in ("cursor", "status", "job_type"):
                value = _first(query, key)
                if value:
                    payload[key] = value
            return self.adapter.invoke(
                operation="drlink_job_list",
                payload=payload,
                actor=actor,
            )
        if path.startswith("/api/v1/jobs/"):
            job_id = path[len("/api/v1/jobs/") :].strip()
            if not job_id or "/" in job_id:
                raise ControlPlaneError("Management Job was not found.")
            return self.adapter.invoke(
                operation="drlink_job_get",
                payload={"job_id": job_id},
                actor=actor,
            )
        if path == "/api/v1/service-accounts":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Service Account inventory.")
            from drlink_service_accounts import ServiceAccountStore
            with ServiceAccountStore(self.root) as store:
                return store.list_accounts()
        if path == "/api/v1/webhooks":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Webhook inventory.")
            from drlink_webhooks import WebhookStore
            with WebhookStore(self.root) as store:
                return store.list_webhooks()
        if path == "/api/v1/proxy-users":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Proxy User management.")
            from drlink_control_plane import ControlPlane
            from drlink_proxy_tls import proxy_endpoint
            from drlink_proxy_users import list_proxy_users
            plane = ControlPlane(self.root)
            try:
                return {"items": list_proxy_users(plane), "endpoint": proxy_endpoint(self.root)}
            finally:
                plane.close()
        if path == "/api/v1/ai-accounts":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for AI account management.")
            import drlink_mcp_accounts as accounts
            from drlink_control_plane import ControlPlane
            plane = ControlPlane(self.root)
            try:
                url = plane.mcp_public_url()
                return {
                    "accounts": accounts.list_accounts(plane),
                    "connections": accounts.list_connections(plane),
                    "requests": accounts.list_requests(plane),
                    "endpoint": url if str(url or "").startswith("https://") else "",
                }
            finally:
                plane.close()
        if path == "/api/v1/operators":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Web operator management.")
            return {"items": self.auth.list_operators()}
        if path == "/api/v1/saved-views":
            return {"items": self.auth.list_saved_views(principal.operator_id)}
        if path == "/api/v1/sessions":
            return {"items": self.auth.list_sessions(principal.operator_id)}
        raise ControlPlaneError("Web API route was not found.")

    def _write_proxy_user(
        self, path: str, body: dict[str, Any], principal: WebPrincipal
    ) -> dict[str, Any]:
        """Proxy User changes. A password goes in and is never part of an answer."""
        import drlink_proxy_users as users
        from drlink_control_plane import ConfirmationRequired, ControlPlane

        who = {"actor": "web:" + principal.operator_id, "interface": "WEB"}
        plane = ControlPlane(self.root)
        try:
            if path == "/api/v1/proxy-users":
                result = users.create_proxy_user(
                    plane, body.get("name"), body.get("password"),
                    description=body.get("description") or "", **who,
                )
            else:
                user_id = body.get("id")
                if not isinstance(user_id, str) or not user_id.startswith("pxu_"):
                    raise ControlPlaneError("Proxy User ID is required.")
                row = plane.conn.execute(
                    "SELECT name FROM proxy_users WHERE id=?", (user_id,)
                ).fetchone()
                if row is None:
                    raise ControlPlaneError("Proxy User was not found.")
                name = str(row["name"])
                if path == "/api/v1/proxy-users/password":
                    result = users.set_proxy_user_password(
                        plane, name, body.get("password"), **who
                    )
                elif path == "/api/v1/proxy-users/status":
                    result = users.set_proxy_user_status(
                        plane, name, str(body.get("status") or ""),
                        confirm=body.get("confirm") is True, **who,
                    )
                elif path == "/api/v1/proxy-users/delete":
                    result = users.delete_proxy_user(plane, name, **who)
                else:
                    raise ControlPlaneError("Proxy User operation was not found.")
        except ConfirmationRequired as exc:
            raise ControlPlaneError(
                str(exc.impact.get("warning") or "This change must be confirmed.")
                + " Confirm the change and try again. No changes were applied."
            ) from exc
        finally:
            plane.close()
        entity = result["entity"]
        return {
            "id": entity["id"],
            "name": entity["name"],
            "operation": result["operation"],
            "revision": result.get("revision"),
        }

    def _write_ai_account(
        self, path: str, body: dict[str, Any], principal: WebPrincipal
    ) -> dict[str, Any]:
        """MCP account changes and sign-in decisions. No token or code is returned."""
        import drlink_mcp_accounts as accounts
        from drlink_control_plane import ConfirmationRequired, ControlPlane

        who = {"actor": "web:" + principal.operator_id, "interface": "WEB"}
        plane = ControlPlane(self.root)

        def identity() -> str:
            row = plane.conn.execute(
                "SELECT name FROM ai_principals WHERE id=?", (str(body.get("id") or ""),)
            ).fetchone()
            if row is None or plane.get_principal(str(row["name"])) is None:
                raise ControlPlaneError("AI Identity was not found.")
            return str(row["name"])

        try:
            if path in ("/api/v1/ai-accounts/approve", "/api/v1/ai-accounts/deny"):
                request_id = str(body.get("request_id") or "")
                if request_id not in {row["id"] for row in accounts.list_requests(plane)}:
                    raise ControlPlaneError(
                        "This sign-in request is no longer waiting. No changes were applied."
                    )
                if path.endswith("/approve"):
                    name = identity()
                    done = plane.approve_oauth_pending(request_id, name, **who)
                else:
                    name = ""
                    done = plane.deny_oauth_pending(request_id, **who)
                return {"request_id": request_id, "status": done["status"], "name": name}
            if path == "/api/v1/ai-accounts":
                result = accounts.create_account(
                    plane, body.get("name"), description=body.get("description") or "",
                    expires_at=body.get("expires_at"), **who,
                )
            elif path == "/api/v1/ai-accounts/update":
                enabled = body.get("enabled")
                if enabled is not None and not isinstance(enabled, bool):
                    raise ControlPlaneError("enabled must be a boolean.")
                result = accounts.update_account(
                    plane, identity(), enabled=enabled, expires_at=body.get("expires_at"),
                    command_timeout=body.get("command_timeout"),
                    confirm=body.get("confirm") is True, **who,
                )
            elif path == "/api/v1/ai-accounts/disconnect":
                ident = str(body.get("connection_id") or "")
                if not ident.startswith("aic_"):
                    raise ControlPlaneError("Connection ID is required.")
                result = accounts.disconnect(plane, connection_id=ident, **who)
            else:
                raise ControlPlaneError("AI account operation was not found.")
        except ConfirmationRequired as exc:
            raise ControlPlaneError(
                str(exc.impact.get("warning") or "This change must be confirmed.")
                + " Confirm the change and try again. No changes were applied."
            ) from exc
        finally:
            plane.close()
        entity = result["entity"]
        return {
            "id": entity["id"],
            "name": entity["name"],
            "operation": result["operation"],
            "revision": result.get("revision"),
        }

    def write_api(
        self,
        path: str,
        body: dict[str, Any],
        principal: WebPrincipal,
    ) -> dict[str, Any]:
        if path.startswith("/api/v1/webhooks"):
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Webhook management.")
            from drlink_webhooks import WebhookStore
            with WebhookStore(self.root) as store:
                if path == "/api/v1/webhooks":
                    if not isinstance(body.get("event_classes"), list):
                        raise ControlPlaneError("Webhook event classes must be a list.")
                    return store.create(
                        name=body.get("name"), url=body.get("url"),
                        event_classes=body["event_classes"], actor_id="web:" + principal.operator_id,
                    )
                webhook_id = body.get("webhook_id")
                if not isinstance(webhook_id, str) or not webhook_id.startswith("wh_"):
                    raise ControlPlaneError("Webhook ID is required.")
                if path == "/api/v1/webhooks/rotate":
                    return store.rotate_secret(webhook_id, actor_id="web:" + principal.operator_id)
                if path == "/api/v1/webhooks/test":
                    return store.test_delivery(webhook_id, actor_id="web:" + principal.operator_id)
                if path == "/api/v1/webhooks/disable":
                    store.disable(webhook_id, actor_id="web:" + principal.operator_id)
                    return {"id": webhook_id, "enabled": False}
                if path == "/api/v1/webhooks/enable":
                    store.enable(webhook_id, actor_id="web:" + principal.operator_id)
                    return {"id": webhook_id, "enabled": True}
            raise ControlPlaneError("Webhook operation was not found.")
        if path.startswith("/api/v1/service-accounts"):
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Service Account management.")
            from drlink_service_accounts import ServiceAccountStore
            with ServiceAccountStore(self.root) as store:
                if path == "/api/v1/service-accounts":
                    return store.create(
                        name=body.get("name"), permissions=body.get("permissions"),
                        expires_at=body.get("expires_at") or "",
                        actor_id="web:" + principal.operator_id,
                    )
                account_id = body.get("account_id")
                if not isinstance(account_id, str) or not account_id.startswith("msa_"):
                    raise ControlPlaneError("Service Account ID is required.")
                if path == "/api/v1/service-accounts/rotate":
                    return store.rotate(account_id, actor_id="web:" + principal.operator_id)
                if path == "/api/v1/service-accounts/revoke":
                    store.revoke(account_id, actor_id="web:" + principal.operator_id)
                    return {"id": account_id, "enabled": False}
            raise ControlPlaneError("Service Account operation was not found.")
        if path == "/api/v1/proxy-users" or path.startswith("/api/v1/proxy-users/"):
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Proxy User management.")
            return self._write_proxy_user(path, body, principal)
        if path == "/api/v1/ai-accounts" or path.startswith("/api/v1/ai-accounts/"):
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for AI account management.")
            return self._write_ai_account(path, body, principal)
        if path == "/api/v1/operators":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Web operator management.")
            return self.auth.create_operator_local(
                username=str(body.get("username") or ""),
                role=str(body.get("role") or ""),
                password=str(body.get("password") or ""),
            )
        if path.startswith("/api/v1/operators/") and path.endswith("/mfa"):
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Web operator management.")
            operator_id = path[len("/api/v1/operators/") : -len("/mfa")].strip("/")
            if not operator_id or "/" in operator_id:
                raise ControlPlaneError("Web operator was not found.")
            if not isinstance(body.get("required"), bool):
                raise ControlPlaneError("required must be a boolean.")
            return self.auth.set_operator_mfa_required(
                operator_id,
                required=bool(body["required"]),
                actor_id=principal.operator_id,
            )
        if path == "/api/v1/auth/logout":
            self.auth.revoke_session(
                principal.session_id, actor_id=principal.operator_id
            )
            return {"status": "logged_out"}
        if path == "/api/v1/jobs/diagnostic":
            payload = {"job_type": str(body.get("job_type") or "")}
            for key in ("resource_type", "resource"):
                if body.get(key) is not None:
                    payload[key] = str(body.get(key) or "")
            return self.adapter.invoke(
                operation="drlink_diagnostic_job_start",
                payload=payload,
                actor=self._actor(principal),
            )
        if path == "/api/v1/jobs/agent-update-rollout/preview":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Managed Update rollout.")
            targets = body.get("targets")
            canaries = body.get("canary_targets") or []
            artifact = body.get("artifact")
            if not isinstance(targets, list) or not isinstance(canaries, list):
                raise ControlPlaneError("Rollout target and canary lists are required.")
            if not isinstance(artifact, dict):
                raise ControlPlaneError("Rollout artifact identity must be an object.")
            return self.adapter.rollout_preview(
                actor=self._actor(principal),
                targets=targets, canary_targets=canaries, artifact=artifact,
                wave_size=body.get("wave_size", 10),
                failure_threshold_percent=body.get("failure_threshold_percent", 0),
            )
        if path == "/api/v1/jobs/agent-update-rollout":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Managed Update rollout.")
            payload = {
                "targets": body.get("targets") or [],
                "canary_targets": body.get("canary_targets") or [],
                "artifact": body.get("artifact") or {},
            }
            for key in ("wave_size", "failure_threshold_percent"):
                if body.get(key) is not None:
                    payload[key] = body[key]
            return self.adapter.invoke(
                operation="drlink_agent_update_rollout_start",
                payload=payload,
                actor=self._actor(principal),
            )
        if path == "/api/v1/jobs/agent-update-rollout/control":
            if principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Admin role is required for Managed Update rollout.")
            job_id = str(body.get("job_id") or "").strip()
            action = str(body.get("action") or "").strip().lower()
            if not job_id or action not in ("pause", "resume"):
                raise ControlPlaneError("job_id and pause/resume action are required.")
            return self.adapter.rollout_control(
                job_id, actor=self._actor(principal), action=action,
            )
        if path == "/api/v1/jobs/cancel":
            job_id = str(body.get("job_id") or "").strip()
            if not job_id:
                raise ControlPlaneError("job_id is required.")
            return self.adapter.job_cancel(
                job_id,
                actor=self._actor(principal),
            )
        if path == "/api/v1/diagnose":
            payload = {"plane": str(body.get("plane") or "")}
            for key in ("source", "destination", "service", "permission"):
                value = body.get(key)
                if value is not None:
                    payload[key] = str(value)
            return self.adapter.invoke(
                operation="drlink_diagnose_connection",
                payload=payload,
                actor=self._actor(principal),
            )
        if path == "/api/v1/audit/export":
            filters = body.get("filters") or {}
            if not isinstance(filters, dict):
                raise ControlPlaneError("Audit export filters must be an object.")
            return self.adapter.audit_export_create(
                actor=self._actor(principal),
                filters=dict(filters),
            )
        if path == "/api/v1/audit/retention/configure":
            return self.adapter.audit_retention_configure(
                actor=self._actor(principal),
                control_days=body.get("control_days"),
                access_days=body.get("access_days"),
                max_events=body.get("max_events"),
            )
        if path == "/api/v1/audit/retention/run":
            return self.adapter.audit_retention_run(
                actor=self._actor(principal)
            )
        if path == "/api/v1/inventory/export":
            return self.adapter.inventory_export_create(
                actor=self._actor(principal)
            )
        if path == "/api/v1/fleet/metadata/preview":
            changes = body.get("changes")
            if not isinstance(changes, dict):
                raise ControlPlaneError("Fleet metadata changes must be an object.")
            return self.adapter.fleet_metadata_preview(
                actor=self._actor(principal),
                resource_type=str(body.get("resource_type") or "managed-host"),
                resource=str(body.get("resource") or ""),
                changes=dict(changes),
            )
        if path == "/api/v1/fleet/metadata/apply":
            return self.adapter.fleet_metadata_apply(
                actor=self._actor(principal),
                change_plan_id=str(body.get("change_plan_id") or ""),
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/guided/preview":
            change_type = str(body.get("change_type") or "").strip()
            payload = body.get("payload")
            if not isinstance(payload, dict):
                raise ControlPlaneError("Guided change payload must be an object.")
            return self.adapter.invoke(
                operation="drlink_guided_change_preview",
                payload={"change_type": change_type, "payload": payload},
                actor=self._actor(principal),
            )
        if path == "/api/v1/guided/apply":
            return self.adapter.invoke(
                operation="drlink_guided_change_apply",
                payload={
                    "change_plan_id": str(body.get("change_plan_id") or ""),
                    "confirmation": str(body.get("confirmation") or ""),
                },
                actor=self._actor(principal),
            )
        if path == "/api/v1/remote-services/preview":
            payload = {
                "owner": str(body.get("owner") or ""),
                "name": str(body.get("name") or ""),
                "operation": str(body.get("operation") or ""),
            }
            if body.get("destination") is not None:
                payload["destination"] = str(body.get("destination") or "")
            if body.get("service") is not None:
                payload["service"] = str(body.get("service") or "")
            if body.get("enabled") is not None:
                payload["enabled"] = body.get("enabled")
            return self.adapter.invoke(
                operation="drlink_remote_service_preview",
                payload=payload,
                actor=self._actor(principal),
            )
        if path == "/api/v1/remote-services/apply":
            return self.adapter.invoke(
                operation="drlink_remote_service_apply",
                payload={
                    "change_plan_id": str(body.get("change_plan_id") or ""),
                    "confirmation": str(body.get("confirmation") or ""),
                },
                actor=self._actor(principal),
            )
        if path == "/api/v1/temporary-access-requests":
            duration = body.get("duration_seconds")
            if isinstance(duration, bool) or not isinstance(duration, int):
                raise ControlPlaneError("duration_seconds must be an integer.")
            return self.adapter.temporary_access_request_create(
                actor=self._actor(principal),
                plane=str(body.get("plane") or ""),
                rule=str(body.get("rule") or ""),
                purpose=str(body.get("purpose") or ""),
                duration_seconds=duration,
            )
        if path.startswith("/api/v1/temporary-access-requests/"):
            suffix = path[len("/api/v1/temporary-access-requests/") :]
            parts = [item for item in suffix.split("/") if item]
            if len(parts) != 2:
                raise ControlPlaneError("Temporary Access request operation was not found.")
            request_id, action = parts
            row_version = body.get("row_version")
            if isinstance(row_version, bool) or not isinstance(row_version, int):
                raise ControlPlaneError("row_version must be an integer.")
            if action == "review":
                approved = body.get("approved_duration_seconds")
                if approved is not None and (isinstance(approved, bool) or not isinstance(approved, int)):
                    raise ControlPlaneError("approved_duration_seconds must be an integer.")
                return self.adapter.temporary_access_request_review(
                    request_id,
                    actor=self._actor(principal),
                    decision=str(body.get("decision") or ""),
                    approved_duration_seconds=approved,
                    reason=str(body.get("reason") or ""),
                    row_version=row_version,
                )
            if action == "revoke":
                return self.adapter.temporary_access_request_revoke(
                    request_id,
                    actor=self._actor(principal),
                    row_version=row_version,
                )
            raise ControlPlaneError("Temporary Access request operation was not found.")
        if path == "/api/v1/temporary-access/preview":
            payload = {
                "plane": str(body.get("plane") or ""),
                "rule": str(body.get("rule") or ""),
                "operation": str(body.get("operation") or ""),
            }
            if body.get("expires_at") is not None:
                payload["expires_at"] = str(body.get("expires_at") or "")
            return self.adapter.invoke(
                operation="drlink_temporary_access_preview",
                payload=payload,
                actor=self._actor(principal),
            )
        if path == "/api/v1/temporary-access/apply":
            return self.adapter.invoke(
                operation="drlink_temporary_access_apply",
                payload={
                    "change_plan_id": str(body.get("change_plan_id") or ""),
                    "confirmation": str(body.get("confirmation") or ""),
                },
                actor=self._actor(principal),
            )
        if path == "/api/v1/emergency-cutoff/preview":
            payload = {
                "plane": str(body.get("plane") or ""),
                "scope_kind": str(body.get("scope_kind") or ""),
                "scope_ref": str(body.get("scope_ref") or ""),
                "operation": str(body.get("operation") or "apply"),
            }
            if body.get("reason") is not None:
                payload["reason"] = str(body.get("reason") or "")
            return self.adapter.invoke(
                operation="drlink_emergency_cutoff_preview",
                payload=payload,
                actor=self._actor(principal),
            )
        if path == "/api/v1/emergency-cutoff/apply":
            operation = str(body.get("operation") or "apply").strip().lower()
            tool = (
                "drlink_emergency_cutoff_clear"
                if operation == "clear"
                else "drlink_emergency_cutoff_apply"
            )
            return self.adapter.invoke(
                operation=tool,
                payload={
                    "change_plan_id": str(body.get("change_plan_id") or ""),
                    "confirmation": str(body.get("confirmation") or ""),
                },
                actor=self._actor(principal),
            )
        actor = self._actor(principal)
        if path == "/api/v1/policy/trace":
            return self.adapter.policy_decision_trace(
                actor=actor,
                plane=str(body.get("plane") or ""),
                source=str(body.get("source") or ""),
                destination=str(body.get("destination") or ""),
                service=str(body.get("service") or ""),
                permission=str(body.get("permission") or ""),
                path=str(body.get("path") or ""),
            )
        if path == "/api/v1/policy-tests/run":
            return self.adapter.policy_regression_run(
                actor=actor,
                required_only=bool(body.get("required_only", False)),
            )
        if path == "/api/v1/policy-tests/preview":
            definition = body.get("definition")
            if not isinstance(definition, dict):
                raise ControlPlaneError(
                    "Policy Regression Test definition must be an object."
                )
            return self.adapter.policy_regression_preview(
                actor=actor,
                operation=str(body.get("operation") or "set"),
                definition=dict(definition),
            )
        if path == "/api/v1/policy-tests/apply":
            return self.adapter.policy_regression_apply(
                actor=actor,
                change_plan_id=str(body.get("change_plan_id") or ""),
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/managed-hosts/admission/preview":
            return self.adapter.managed_host_admission_preview(
                host=str(body.get("host") or ""),
                operation=str(body.get("operation") or ""),
                actor=actor,
            )
        if path == "/api/v1/managed-hosts/admission/apply":
            return self.adapter.managed_host_admission_apply(
                change_plan_id=str(body.get("change_plan_id") or ""),
                confirmation=str(body.get("confirmation") or ""),
                actor=actor,
            )
        if path == "/api/v1/managed-hosts/lifecycle/preview":
            return self.adapter.managed_host_lifecycle_preview(
                host=str(body.get("host") or ""),
                operation=str(body.get("operation") or ""),
                actor=actor,
            )
        if path == "/api/v1/managed-hosts/lifecycle/apply":
            return self.adapter.managed_host_lifecycle_apply(
                change_plan_id=str(body.get("change_plan_id") or ""),
                confirmation=str(body.get("confirmation") or ""),
                actor=actor,
            )
        if path == "/api/v1/system/certificate/preflight":
            return self.adapter.certificate_preflight(actor=actor)
        if path == "/api/v1/system/certificate/configure":
            settings = {
                key: body[key]
                for key in (
                    "mode",
                    "hostname",
                    "contact_email",
                    "acme_environment",
                )
                if key in body
            }
            return self.adapter.certificate_configure(
                settings,
                actor=actor,
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/certificate/issue":
            return self.adapter.certificate_issue(
                actor=actor,
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/certificate/import":
            return self.adapter.certificate_import(
                actor=actor,
                cert_pem=str(body.get("cert_pem") or ""),
                key_pem=str(body.get("key_pem") or ""),
                chain_pem=str(body.get("chain_pem") or ""),
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/certificate/renew":
            return self.adapter.certificate_renew(
                actor=actor,
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/update/check":
            return self.adapter.update_check(
                str(body.get("target") or ""),
                actor=actor,
            )
        if path == "/api/v1/system/update/product":
            return self.adapter.update_product_apply(
                actor=actor,
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/update/engine":
            return self.adapter.update_engine_apply(
                actor=actor,
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/backup/validate":
            return self.adapter.backup_validate(
                str(body.get("path") or ""),
                actor=actor,
            )
        if path == "/api/v1/system/backup/create":
            return self.adapter.backup_create(actor=actor)
        if path == "/api/v1/system/restore":
            return self._restore_apply(
                actor=actor,
                path=str(body.get("path") or ""),
                confirmation=str(body.get("confirmation") or ""),
            )
        if path == "/api/v1/system/support-bundle":
            return self.adapter.support_bundle_create(actor=actor)
        if path == "/api/v1/enrollments/manual":
            return self.adapter.enrollment_issue_manual(
                actor=actor,
                platform=str(body.get("platform") or ""),
                ttl_seconds=body.get("ttl_seconds"),
                label=str(body.get("label") or ""),
                note=str(body.get("note") or ""),
            )
        if path == "/api/v1/enrollments/zero-touch":
            ttl_value = body.get("ttl_seconds")
            return self.adapter.enrollment_issue_zero_touch(
                actor=actor,
                platform=str(body.get("platform") or ""),
                ttl_seconds=ttl_value,
                label=str(body.get("label") or ""),
                note=str(body.get("note") or ""),
                pre_approved=body.get("pre_approved", False),
            )
        if path == "/api/v1/drafts":
            return self.adapter.draft_create(
                actor=actor,
                bundle_text=str(body.get("bundle_text") or ""),
            )
        if path.startswith("/api/v1/drafts/"):
            suffix = path[len("/api/v1/drafts/") :]
            parts = [item for item in suffix.split("/") if item]
            if len(parts) != 2:
                raise ControlPlaneError("Web API route was not found.")
            draft_id, action = parts
            if action == "update":
                return self.adapter.draft_update(
                    draft_id, actor=actor, bundle_text=str(body.get("bundle_text") or "")
                )
            if action == "test":
                return self.adapter.draft_test(draft_id, actor=actor)
            if action == "diff":
                return self.adapter.draft_diff(draft_id, actor=actor)
            if action == "preview":
                return self.adapter.draft_preview(draft_id, actor=actor)
            if action == "apply":
                return self.adapter.draft_apply(
                    draft_id,
                    actor=actor,
                    change_plan_id=str(body.get("change_plan_id") or ""),
                    confirmation=str(body.get("confirmation") or ""),
                )
            if action == "cancel":
                return self.adapter.draft_cancel(draft_id, actor=actor)
            raise ControlPlaneError("Web API route was not found.")
        if path == "/api/v1/saved-views":
            return self.auth.save_view(
                principal.operator_id,
                name=str(body.get("name") or ""),
                payload=body.get("payload")
                if isinstance(body.get("payload"), dict)
                else {},
            )
        if path == "/api/v1/sessions/revoke":
            session_id = str(body.get("session_id") or "").strip()
            if not session_id:
                raise ControlPlaneError("session_id is required.")
            allowed = {
                str(item["id"]) for item in self.auth.list_sessions(principal.operator_id)
            }
            if session_id not in allowed and principal.role != ROLE_ADMIN:
                raise ControlPlaneError("Session is not owned by this operator.")
            if not self.auth.revoke_session(
                session_id, actor_id=principal.operator_id
            ):
                raise ControlPlaneError("Session was not found or already revoked.")
            return {"status": "revoked", "session_id": session_id}
        raise ControlPlaneError("Web API route was not found.")


def _first(query: dict[str, list[str]], name: str) -> str:
    values = query.get(name) or []
    return str(values[0]) if values else ""


def _session_cookie(token: str, *, secure: bool) -> str:
    attrs = [
        "%s=%s" % (SESSION_COOKIE, token),
        "Path=/",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=28800",
    ]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


def _clear_session_cookie(*, secure: bool) -> str:
    attrs = [
        "%s=" % SESSION_COOKIE,
        "Path=/",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=0",
    ]
    if secure:
        attrs.append("Secure")
    return "; ".join(attrs)


class DrlinkWebHandler(BaseHTTPRequestHandler):
    server_version = "DataRelayLinkWeb/3.0"
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> WebApplication:
        return self.server.app  # type: ignore[attr-defined]

    @property
    def _secure(self) -> bool:
        return self.app.secure_cookie

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("DRLINK_WEB_QUIET") == "1":
            return
        super().log_message(fmt, *args)

    def _security_headers(self, *, api: bool = False) -> None:
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if api:
            self.send_header("Cache-Control", "no-store")

    def _json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        cookie: Optional[str] = None,
    ) -> None:
        raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self._security_headers(api=True)
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _body_json(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError as exc:
            raise ControlPlaneError("Invalid Content-Length.") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ControlPlaneError("Request body is too large.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ControlPlaneError("Request body must be valid JSON.") from exc
        if not isinstance(body, dict):
            raise ControlPlaneError("Request body must be a JSON object.")
        return body

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie") or ""
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return ""
        morsel = jar.get(SESSION_COOKIE)
        return morsel.value if morsel else ""

    def _principal(self, *, csrf: bool = False) -> Optional[WebPrincipal]:
        return self.app.session_principal(
            self._cookie_token(),
            csrf_token=self.headers.get("X-CSRF-Token"),
            require_csrf=csrf,
        )

    def _check_web_ingress(self) -> bool:
        forwarded_headers = self.headers.get_all("X-Forwarded-For") or []
        # Ambiguous duplicate proxy chains are not an identity assertion.
        if len(forwarded_headers) > 1 and self.app.web_ingress_active:
            self._error(403, "management ingress denied")
            return False
        decision = self.app.authorize_web_ingress(
            str(self.client_address[0]) if self.client_address else None,
            forwarded_headers[0] if forwarded_headers else None,
        )
        if decision.allowed:
            self._source_addr = self.app.effective_source(
                str(self.client_address[0]),
                forwarded_headers[0] if len(forwarded_headers) == 1 else None,
            )
            return True
        self._error(403, "management ingress denied")
        return False

    def do_GET(self) -> None:
        if not self._check_web_ingress():
            return
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/automation/v1/"):
            self._error(405, "Automation API uses POST.")
            return
        if parsed.path == "/healthz":
            self._json(
                200,
                {
                    "service": "drlink-web",
                    "status": "ok",
                    "core_health_endpoint": "/api/v1/health",
                },
            )
            return
        if parsed.path.startswith("/api/"):
            principal = self._principal()
            if principal is None:
                self._error(401, "authentication required")
                return
            if parsed.path in (
                ADMIN_WEB_INGRESS_STATUS_PATH, ADMIN_CONNECTIVITY_STATUS_PATH,
                ADMIN_CONFIG_HISTORY_PATH,
            ) and principal.role != ROLE_ADMIN:
                self._error(403, "Administrator role required.")
                return
            try:
                payload = self.app.read_api(
                    parsed.path, parse_qs(parsed.query, keep_blank_values=True), principal
                )
                self._json(200, payload)
            except ManagementAuthorizationError as exc:
                self._error(403, str(exc))
            except ControlPlaneError as exc:
                self._error(400, str(exc))
            except Exception:
                self._error(500, "internal error")
            return
        self._static(parsed.path)

    def do_POST(self) -> None:
        if not self._check_web_ingress():
            return
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/automation/v1/"):
            from drlink_automation_api import AutomationApi
            from drlink_service_accounts import (
                ServiceAccountRateLimited, ServiceAccountUnauthenticated,
            )
            header = str(self.headers.get("Authorization") or "")
            if not header.startswith("Bearer ") or len(header) > 512:
                self._error(401, "Service Account bearer credential required")
                return
            try:
                body = self._body_json()
                api = AutomationApi(self.app.root)
                try:
                    keys = self.headers.get_all("Idempotency-Key") or []
                    if len(keys) > 1:
                        raise ControlPlaneError("Only one Idempotency-Key is allowed.")
                    result = api.invoke(
                        parsed.path, header[7:].strip(), body,
                        idempotency_key=keys[0] if keys else None,
                    )
                finally:
                    api.close()
                self._json(200, result)
            except ServiceAccountRateLimited:
                self._error(429, "Automation API rate limit exceeded")
            except ServiceAccountUnauthenticated:
                self._error(401, "invalid Service Account credential")
            except ControlPlaneError:
                self._error(403, "Automation API request denied")
            except Exception:
                self._error(500, "internal error")
            return
        if parsed.path in ("/api/v1/auth/login/start", "/api/v1/auth/login/complete"):
            try:
                body = self._body_json()
                if parsed.path.endswith("/start"):
                    payload = self.app.begin_password_login(
                        body,
                        source_addr=self._source_addr,
                        user_agent=self.headers.get("User-Agent") or "",
                    )
                else:
                    payload = self.app.complete_password_login(
                        body,
                        source_addr=self._source_addr,
                        user_agent=self.headers.get("User-Agent") or "",
                    )
                token = payload.pop("_session_token", None)
                self._json(
                    200, payload,
                    cookie=_session_cookie(str(token), secure=self._secure)
                    if token else None,
                )
            except ControlPlaneError:
                self._error(401, "invalid credentials or MFA")
            except Exception:
                self._error(500, "internal error")
            return
        if parsed.path == "/api/v1/auth/login/cancel":
            try:
                self._json(200, self.app.cancel_password_login(self._body_json()))
            except ControlPlaneError:
                self._error(400, "invalid login challenge")
            except Exception:
                self._error(500, "internal error")
            return
        if parsed.path == "/api/v1/auth/login":
            try:
                body = self._body_json()
                payload = self.app.authenticate(
                    body,
                    source_addr=self._source_addr,
                    user_agent=self.headers.get("User-Agent") or "",
                )
                token = payload.pop("_session_token", None)
                self._json(
                    200,
                    payload,
                    cookie=_session_cookie(str(token), secure=self._secure)
                    if token
                    else None,
                )
            except ControlPlaneError:
                self._error(401, "invalid credentials or MFA")
            except Exception:
                self._error(500, "internal error")
            return
        if parsed.path == "/api/v1/auth/mfa/enroll/cancel":
            try:
                body = self._body_json()
                self._json(200, self.app.cancel_mfa_enrollment(body))
            except ControlPlaneError as exc:
                self._error(400, str(exc))
            except Exception:
                self._error(500, "internal error")
            return
        if parsed.path == "/api/v1/auth/mfa/enroll/confirm":
            try:
                body = self._body_json()
                payload = self.app.confirm_mfa_enrollment(
                    body,
                    source_addr=self._source_addr,
                    user_agent=self.headers.get("User-Agent") or "",
                )
                token = str(payload.pop("_session_token"))
                self._json(
                    200,
                    payload,
                    cookie=_session_cookie(token, secure=self._secure),
                )
            except ControlPlaneError as exc:
                self._error(400, str(exc))
            except Exception:
                self._error(500, "internal error")
            return
        principal = self._principal(csrf=True)
        if principal is None:
            self._error(403, "authenticated session and CSRF token required")
            return
        try:
            body = self._body_json()
            payload = self.app.write_api(parsed.path, body, principal)
            clear = parsed.path in (
                "/api/v1/auth/logout",
                "/api/v1/system/restore",
            )
            self._json(
                200,
                payload,
                cookie=_clear_session_cookie(secure=self._secure)
                if clear
                else None,
            )
        except ManagementAuthorizationError as exc:
            self._error(403, str(exc))
        except ControlPlaneError as exc:
            self._error(400, str(exc))
        except Exception:
            self._error(500, "internal error")

    def _static(self, request_path: str) -> None:
        raw = unquote(str(request_path or "/"))
        if raw in ("", "/"):
            rel = Path("index.html")
        else:
            rel = Path(raw.lstrip("/"))
        if rel.is_absolute() or ".." in rel.parts:
            self._error(404, "not found")
            return
        target = (self.app.static_root / rel).resolve()
        root = self.app.static_root.resolve()
        try:
            target.relative_to(root)
        except ValueError:
            self._error(404, "not found")
            return
        if not target.is_file():
            if "." not in rel.name:
                target = root / "index.html"
            if not target.is_file():
                self._error(404, "not found")
                return
        try:
            raw_bytes = target.read_bytes()
        except OSError:
            self._error(404, "not found")
            return
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw_bytes)))
        # app.js/styles.css use stable names, so browsers must revalidate them
        # after Web package upgrades. Long-lived caching is safe only for
        # ancillary assets whose stale copy cannot keep an old application UI.
        revalidate = target.name in {"index.html", "app.js", "styles.css", "foundation.css"}
        self.send_header(
            "Cache-Control",
            "no-cache" if revalidate else "public, max-age=3600",
        )
        self._security_headers(api=False)
        self.end_headers()
        self.wfile.write(raw_bytes)


class DrlinkWebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, app: WebApplication):
        self.app = app
        super().__init__(server_address, DrlinkWebHandler)

    def server_close(self) -> None:
        try:
            self.app.close()
        finally:
            super().server_close()


class ConsoleCoreHandler(DrlinkWebHandler):
    """The same routes, reached only through the unprivileged frontend."""

    disable_nagle_algorithm = False

    def setup(self) -> None:
        # AF_UNIX has no peer address; the frontend states the real TCP peer.
        self.client_address = ("console-frontend", 0)
        super().setup()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        peers = self.headers.get_all(PEER_HEADER) or []
        tls = self.headers.get_all(TLS_HEADER) or []
        try:
            if len(peers) != 1 or tls not in (["0"], ["1"]):
                raise ValueError("missing frontend context")
            self.client_address = (str(ipaddress.ip_address(peers[0])), 0)
        except ValueError:
            self.close_connection = True
            self._error(400, "invalid console frontend request")
            return False
        self._frontend_tls = tls == ["1"]
        # Take the whole request before answering. Closing with unread data
        # resets the socket, and an early refusal would then reach the client
        # as "outcome unknown".
        length = self.headers.get("Content-Length") or "0"
        if not length.isdigit() or int(length) > MAX_REQUEST_BYTES:
            self.close_connection = True
            self._error(400, "invalid console frontend request")
            return False
        body = self.rfile.read(int(length))
        self.rfile.close()
        self.rfile = io.BytesIO(body)
        self.close_connection = True
        return True

    @property
    def _secure(self) -> bool:
        return self._frontend_tls


class ConsoleCoreServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Private console Core endpoint. Only the frontend account may connect."""

    daemon_threads = True
    request_queue_size = 64

    def __init__(self, app: WebApplication, *, allowed_uids, path: str = "", inherited=None):
        self.app = app
        self.allowed_uids = frozenset(int(uid) for uid in allowed_uids)
        super().__init__(path, ConsoleCoreHandler, bind_and_activate=False)
        if inherited is not None:
            self.socket.close()
            self.socket = inherited
            return
        try:
            self.server_bind()
            os.chmod(path, 0o600)
            self.server_activate()
        except BaseException:
            self.server_close()
            raise

    def verify_request(self, request, client_address) -> bool:
        # File permissions already limit the socket; the kernel-reported peer
        # keeps a wrong mode or group from becoming a management entry point.
        size = struct.calcsize("3i")
        raw = request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
        return struct.unpack("3i", raw)[1] in self.allowed_uids

    def handle_error(self, request, client_address) -> None:
        # The frontend hung up; its own client did, or it was restarted.
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)

    def server_close(self) -> None:
        try:
            self.app.close()
        finally:
            super().server_close()


def _systemd_socket():
    """The one socket systemd passed to this process, if any."""
    if os.environ.pop("LISTEN_PID", "") != str(os.getpid()):
        return None
    count = os.environ.pop("LISTEN_FDS", "")
    if count != "1":
        raise ControlPlaneError("Console Core expects exactly one systemd socket.")
    inherited = socket.socket(fileno=3)
    if inherited.family != socket.AF_UNIX:
        raise ControlPlaneError("Console Core accepts only a Unix socket.")
    return inherited


def core_main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Data Relay Link console Core process")
    parser.add_argument("--root")
    parser.add_argument("--static-root")
    parser.add_argument("--management-acl-file")
    parser.add_argument("--frontend-user", default="drlink-console")
    parser.add_argument("--socket", help="own socket path when systemd passes none")
    args = parser.parse_args(argv)
    try:
        frontend_uid = pwd.getpwnam(args.frontend_user).pw_uid
    except KeyError:
        print("ERROR: console account %s does not exist." % args.frontend_user, file=sys.stderr)
        return 1
    inherited = _systemd_socket()
    if inherited is None and not args.socket:
        print("ERROR: no systemd socket and no --socket path.", file=sys.stderr)
        return 1
    policy, proxies = FoundationManagementPolicy(), ()
    if args.management_acl_file:
        loaded = load_management_ingress(args.management_acl_file)
        policy, proxies = loaded.policy, loaded.trusted_proxy_cidrs
    app = WebApplication(
        args.root, static_root=args.static_root,
        management_acl=policy, trusted_proxy_cidrs=proxies,
    )
    # uid 0 already owns Core state; it is allowed so the installer can probe.
    server = ConsoleCoreServer(
        app, allowed_uids={0, frontend_uid}, path=args.socket or "", inherited=inherited,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def create_server(
    *,
    root: Optional[str] = None,
    listen: str = DEFAULT_WEB_LISTEN,
    port: int = DEFAULT_WEB_PORT,
    static_root: Optional[str] = None,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
    management_acl: FoundationManagementPolicy | None = FoundationManagementPolicy(),
    trusted_proxy_cidrs: tuple[str, ...] = (),
    management_acl_file: Optional[str] = None,
) -> DrlinkWebServer:
    if management_acl_file is not None:
        if management_acl != FoundationManagementPolicy() or trusted_proxy_cidrs:
            raise ValueError("cannot combine file and injected ingress policy")
        loaded = load_management_ingress(management_acl_file)
        management_acl = loaded.policy
        trusted_proxy_cidrs = loaded.trusted_proxy_cidrs
    validate_web_bind(listen, tls_cert=tls_cert, tls_key=tls_key)
    use_tls = bool(tls_cert and tls_key)
    app = WebApplication(
        root, static_root=static_root, secure_cookie=use_tls,
        management_acl=management_acl, trusted_proxy_cidrs=trusted_proxy_cidrs,
    )
    server = DrlinkWebServer((listen, int(port)), app)
    if use_tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(tls_cert), str(tls_key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Data Relay Link optional Web Management")
    parser.add_argument("--listen", default=DEFAULT_WEB_LISTEN)
    parser.add_argument("--port", type=int, default=DEFAULT_WEB_PORT)
    parser.add_argument("--root")
    parser.add_argument("--static-root")
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--management-acl-file")
    args = parser.parse_args(argv)
    server = create_server(
        root=args.root,
        listen=args.listen,
        port=args.port,
        static_root=args.static_root,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        management_acl_file=args.management_acl_file,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

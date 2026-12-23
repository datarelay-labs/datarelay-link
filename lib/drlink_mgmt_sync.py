#!/usr/bin/env python3
"""Authenticated Agent↔Server management sync for v2.4 Remote Services.

Server is authoritative for:
  - Network / Service Object catalog subset used by Agents
  - Endpoint allocation / reservation
  - Managed Host Remote Service inventory

Agent stores synchronized runtime/desired state locally and must not mint
authoritative online endpoint reservations when a live management path exists.

Agent↔Server management operations are authenticated with the enrolled Agent
ECDSA P-256 management identity (timestamp, nonce, operation binding, replay
protection). TLS certificate verification is enabled by default.

DRLINK_MGMT_INSECURE is an explicit lab/test-only override. It is never applied
automatically when certificate validation fails.

DRLINK_MGMT_TOKEN is not a production Agent identity and is ignored by this
path.
"""
from __future__ import annotations

import hashlib
import base64
import http.client
import hmac
import json
import logging
import os
import re
import socketserver
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import nullcontext, contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Optional
from urllib.parse import quote, unquote, urlparse, urlunparse

from drlink_control_db import ControlPlaneError, NoOpMutation, utc_now_iso
try:
    import drlink_agent_proxy as AGENT_PROXY
except ModuleNotFoundError as exc:  # Artifact transport must survive damaged Agent files.
    if exc.name != "drlink_agent_proxy":
        raise
    AGENT_PROXY = None
try:  # Server-only: Agent payloads carry no Egress engine or grant store.
    import drlink_install_grant as INSTALL_GRANT
except Exception:  # pragma: no cover - exercised by the Agent payload test
    INSTALL_GRANT = None
try:
    import frp_egress_control as EGRESS_CONTROL
except Exception:  # pragma: no cover - exercised by the Agent payload test
    EGRESS_CONTROL = None
from drlink_transitions import record_managed_request_effect, transition as _state_transition
import drlink_v24 as v24
import frp_mgmt_auth as MGMT

_LOG = logging.getLogger(__name__)


class MgmtSyncError(ControlPlaneError):
    """Raised when the Agent↔Server management path fails."""


class MgmtAmbiguousWriteError(MgmtSyncError):
    """A mutating request may have committed before its response was lost."""


class MgmtAuthError(MgmtSyncError):
    """Raised when management identity authentication fails."""


class MgmtUnavailableError(MgmtSyncError):
    """A read-only request found an unavailable management backend.

    Mutating requests, authentication and TLS failures never use this class:
    callers must not queue intent after an ambiguous remote mutation.
    """


AUTH_REJECTED = (
    "ERROR:\nThe DRLink Server rejected the Agent management identity.\n\n"
    "The Agent may need to be re-enrolled.\n\nNo changes were applied."
)
AUTH_REVOKED = (
    "ERROR:\nThe Agent management identity has been revoked.\n\n"
    "Re-enroll this Agent before retrying.\n\nNo changes were applied."
)
AUTH_NONCE_BUSY = (
    "ERROR:\nThe DRLink Server management path is temporarily busy.\n\n"
    "Retry the operation. Do not re-enroll this Agent.\n\nNo changes were applied."
)
TLS_INSECURE_WARNING = (
    "WARNING: management TLS certificate verification is disabled.\n"
)
_INSECURE_FLAGS = ("1", "yes", "true")


class MgmtAuthContext:
    __slots__ = ("machine_id", "client", "nonce", "now", "allocator")

    def __init__(self, machine_id: str, client: dict, nonce: str, now: int, allocator=None):
        self.machine_id = machine_id
        self.client = client if isinstance(client, dict) else {}
        self.nonce = nonce
        self.now = int(now)
        self.allocator = allocator


def resolve_mgmt_base_url(root: Optional[str] = None) -> Optional[str]:
    """Return the Agent→Server management base URL (no trailing slash), or None."""
    forced = str(os.environ.get("DRLINK_MGMT_URL") or "").strip()
    if forced:
        return forced.rstrip("/")
    base = Path(root) if root else Path("/")
    search = [
        base / "etc/frp/server-endpoint.json",
        base / "var/lib/drlink/server-endpoint.json",
        base / "etc/drlink/server-endpoint.json",
    ]
    search.extend(v24._agent_state_file_candidates("etc/frp/server-endpoint.json", "server-endpoint.json", root))
    for path in search:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        for key in ("mgmt_url", "management_url", "allocator_url", "url"):
            url = str(data.get(key) or "").strip()
            if url:
                return _origin_from_url(url)
        host = str(data.get("host") or data.get("server_addr") or "").strip()
        port = data.get("port") or data.get("allocator_port") or data.get("mgmt_port")
        scheme = str(data.get("scheme") or "https").strip() or "https"
        if host and port:
            return "%s://%s:%s" % (scheme, host, int(port))
    for state_path in v24._agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", root
    ):
        if not state_path.is_file():
            continue
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = None
        if isinstance(state, dict):
            for key in ("allocator_url", "allocator_public_url", "mgmt_url", "management_url"):
                url = str(state.get(key) or "").strip()
                if url:
                    return _origin_from_url(url)
    return None


def _origin_from_url(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return url.rstrip("/")
    return "%s://%s" % (parsed.scheme, parsed.netloc)


LEGACY_ALLOCATOR_BACKEND_PORT = 6099


def rewrite_legacy_backend_url(url: str, public_port: int) -> Optional[str]:
    """Return url with the private allocator port replaced by the public port.

    None means the URL is not a legacy backend origin and must be left alone.
    Port 443 is omitted so the result matches allocator_public_url.
    """
    text = str(url or "").strip()
    parsed = urlparse(text)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    try:
        current = parsed.port
    except ValueError:
        return None
    if current != LEGACY_ALLOCATOR_BACKEND_PORT:
        return None
    try:
        public = int(public_port)
    except (TypeError, ValueError):
        return None
    if public < 1 or public > 65535 or public == LEGACY_ALLOCATOR_BACKEND_PORT:
        return None
    host = parsed.hostname
    if ":" in host:
        host = "[%s]" % host
    netloc = host if public == 443 else "%s:%s" % (host, public)
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def _public_port_for_wss_state(state: dict) -> Optional[int]:
    """Public single-443 port only when explicit WSS evidence is present.

    TCP on port 443 is ambiguous: Direct mode may legitimately use FRPS on
    443 while management remains on the allocator port. Never rewrite the
    management origin from transport port alone.
    """
    transport = str(state.get("frp_transport") or "").strip().lower()
    try:
        port = int(state.get("frp_server_port"))
    except (TypeError, ValueError):
        return None
    if port < 1 or port > 65535 or port == LEGACY_ALLOCATOR_BACKEND_PORT:
        return None
    if transport == "wss":
        return port
    return None


def _rewrite_url_fields(data: dict, public_port: int, keys: tuple[str, ...]) -> bool:
    changed = False
    for key in keys:
        current = data.get(key)
        if not isinstance(current, str) or not current.strip():
            continue
        updated = rewrite_legacy_backend_url(current, public_port)
        if updated and updated != current:
            data[key] = updated
            changed = True
    return changed


def _agent_root(root: Optional[str]) -> Path:
    return Path(root) if root else Path("/")


def _load_json_dict(path: Path) -> Optional[dict]:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _unique_paths(paths: list[Path]) -> list[Path]:
    seen = set()
    unique = []
    for path in paths:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def _client_state_path(root: Optional[str]) -> Optional[Path]:
    base = _agent_root(root)
    for path in v24._agent_state_file_candidates(
        "etc/frp/client-state.json", "client-state.json", str(base) if root else None
    ):
        if _load_json_dict(path) is not None:
            return path
    return None


def _server_endpoint_paths(root: Optional[str]) -> list[Path]:
    base = _agent_root(root)
    paths = [
        base / "etc/frp/server-endpoint.json",
        base / "var/lib/drlink/server-endpoint.json",
        base / "etc/drlink/server-endpoint.json",
    ]
    paths.extend(
        v24._agent_state_file_candidates(
            "etc/frp/server-endpoint.json", "server-endpoint.json", str(base) if root else None
        )
    )
    return [path for path in _unique_paths(paths) if path.is_file()]


def mgmt_origin_state_files(root: Optional[str] = None) -> list[Path]:
    """Files the single-443 origin migration may rewrite."""
    files = []
    state_path = _client_state_path(root)
    if state_path is not None:
        files.append(state_path)
    files.extend(_server_endpoint_paths(root))
    return _unique_paths(files)


def plan_legacy_single443_mgmt_origin(root: Optional[str] = None) -> list[tuple[Path, dict]]:
    """Planned JSON rewrites. Empty for Direct mode and already-public origins."""
    state_path = _client_state_path(root)
    if state_path is None:
        return []
    state = _load_json_dict(state_path)
    if state is None:
        return []
    public_port = _public_port_for_wss_state(state)
    if public_port is None:
        return []
    writes: list[tuple[Path, dict]] = []
    if _rewrite_url_fields(
        state,
        public_port,
        ("allocator_url", "allocator_public_url", "mgmt_url", "management_url"),
    ):
        writes.append((state_path, state))
    for path in _server_endpoint_paths(root):
        loaded = _load_json_dict(path)
        if loaded is None:
            continue
        if _rewrite_url_fields(
            loaded,
            public_port,
            ("mgmt_url", "management_url", "allocator_url", "url"),
        ):
            writes.append((path, loaded))
    return writes


def legacy_single443_mgmt_origin_drift(root: Optional[str] = None) -> bool:
    return bool(plan_legacy_single443_mgmt_origin(root))


def _restore_bytes(path: Path, raw: Optional[bytes], mode: int) -> None:
    if raw is None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".restore", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode & 0o777)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError as cleanup_error:
            _LOG.warning("unable to remove management-origin restore temporary %s: %s",
                         tmp, cleanup_error)
        raise


def _commit_json_files(writes: list[tuple[Path, dict]]) -> None:
    """Replace every planned file, or restore the originals if any replace fails."""
    saved: list[tuple[Path, Optional[bytes], int]] = []
    temps: list[str] = []
    replaced: list[Path] = []
    try:
        for path, data in writes:
            raw = path.read_bytes() if path.is_file() else None
            mode = path.stat().st_mode if path.is_file() else 0o600
            saved.append((path, raw, mode))
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
            temps.append(tmp)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
        for index, (path, _data) in enumerate(writes):
            os.replace(temps[index], path)
            replaced.append(path)
            if (
                os.environ.get("DRLINK_MGMT_ORIGIN_MIGRATE_FAIL_AFTER") == "1"
                and index == 0
            ):
                raise OSError("injected management-origin migration failure")
    except Exception:
        for path, raw, mode in saved:
            if path in replaced or path.is_file():
                _restore_bytes(path, raw, mode)
        raise
    finally:
        for tmp in temps:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass


def migrate_legacy_single443_agent_origin(root: Optional[str] = None) -> bool:
    """Point an existing single-443 Agent at the public management origin.

    Direct-mode state and unlabeled state are not rewritten. Management
    identity, services, transport, and enrollment fields other than the
    legacy :6099 URL are preserved. All rewritten files commit together.
    A second call is a no-op.
    """
    writes = plan_legacy_single443_mgmt_origin(root)
    if not writes:
        return False
    _commit_json_files(writes)
    return True


def snapshot_mgmt_origin_state(root: Optional[str], dest_dir: str) -> None:
    """Copy the exact bytes of every file the origin migration may rewrite."""
    base = _agent_root(root).resolve()
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    lines = []
    for path in mgmt_origin_state_files(root):
        rel = path.resolve().relative_to(base).as_posix()
        blob = dest / rel
        blob.parent.mkdir(parents=True, exist_ok=True)
        blob.write_bytes(path.read_bytes())
        lines.append("%o %s\n" % (path.stat().st_mode & 0o777, rel))
    (dest / "manifest").write_text("".join(lines), encoding="utf-8")


def mgmt_origin_state_matches(root: Optional[str], dest_dir: str) -> bool:
    dest = Path(dest_dir)
    manifest = dest / "manifest"
    if not manifest.is_file():
        return True
    base = _agent_root(root).resolve()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        _mode_text, rel = line.split(" ", 1)
        target = base / rel
        blob = dest / rel
        if not target.is_file() or not blob.is_file():
            return False
        if target.read_bytes() != blob.read_bytes() and not (
                target.name == "client-state.json"
                and _state_without_approval(target) == _state_without_approval(blob)):
            return False
    return True


def _state_without_approval(path: Path) -> Optional[dict]:
    """Agent state minus the host approval, which a restore never rolls back."""
    state = _load_json_dict(path)
    if state is not None:
        state.pop("execution_identity", None)
    return state


def restore_mgmt_origin_state(root: Optional[str], dest_dir: str) -> None:
    """Restore a management-origin snapshot. Missing snapshots are left alone."""
    dest = Path(dest_dir)
    manifest = dest / "manifest"
    if not manifest.is_file():
        return
    base = _agent_root(root).resolve()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        mode_text, rel = line.split(" ", 1)
        target = base / rel
        blob = dest / rel
        if not blob.is_file():
            raise OSError("management-origin snapshot is missing %s" % rel)
        if target.name == "client-state.json":
            from drlink_v24_runtime import _write_agent_state_keeping_approval

            text = blob.read_bytes().decode("utf-8")
            _write_agent_state_keeping_approval(target, json.loads(text), text=text)
            os.chmod(target, int(mode_text, 8) & 0o777)
        else:
            _restore_bytes(target, blob.read_bytes(), int(mode_text, 8))


def use_live_mgmt_path(root: Optional[str] = None) -> bool:
    """Whether Agent mutations should traverse the live Server management API.

    Unit/fault-injection may force local allocation with DRLINK_MGMT_MODE=local
    or DRLINK_SERVER_REACHABLE without a configured management URL.
    """
    mode = str(os.environ.get("DRLINK_MGMT_MODE") or "").strip().lower()
    if mode in ("local", "offline", "0", "no", "false"):
        return False
    if mode in ("live", "remote", "1", "yes", "true"):
        return resolve_mgmt_base_url(root) is not None
    if str(os.environ.get("DRLINK_SERVER_REACHABLE") or "").strip() != "":
        # Explicit reachability fault injection without a mgmt URL → local path.
        if resolve_mgmt_base_url(root) is None:
            return False
    return resolve_mgmt_base_url(root) is not None


def mgmt_insecure_tls_enabled() -> bool:
    """True only when the explicit lab/test TLS override is set."""
    return str(os.environ.get("DRLINK_MGMT_INSECURE") or "").strip().lower() in _INSECURE_FLAGS


def allocator_ca_path(root: Optional[str] = None) -> Optional[Path]:
    base = Path(root) if root else Path("/")
    for rel in (
        "etc/drlink/allocator-ca.crt",
        "etc/frp/allocator-ca.crt",
        "var/lib/drlink/allocator-ca.crt",
    ):
        path = base / rel
        if path.is_file():
            return path
    for path in v24._agent_state_file_candidates(
        "etc/drlink/allocator-ca.crt", "allocator-ca.crt", root
    ):
        if path.is_file():
            return path
    return None


def _tls_context(url: str, root: Optional[str] = None):
    """Build a TLS context. Production default verifies certificates.

    There is no automatic insecure fallback if verification fails.
    """
    if not str(url).lower().startswith("https://"):
        return None
    if mgmt_insecure_tls_enabled():
        sys.stderr.write(TLS_INSECURE_WARNING)
        sys.stderr.flush()
        return ssl._create_unverified_context()
    ca = allocator_ca_path(root)
    try:
        if ca is not None:
            return ssl.create_default_context(cafile=str(ca))
        return ssl.create_default_context()
    except Exception as exc:
        raise MgmtSyncError(
            "ERROR:\nDRLink Server management TLS trust material is invalid.\n\n"
            "No changes were applied."
        ) from exc


def _agent_identity(root: Optional[str] = None) -> dict:
    return v24.load_agent_identity(root)


def _identity_key_path(root: Optional[str] = None) -> Path:
    path = v24.agent_identity_key_path(root)
    if path is None:
        base = Path(root) if root else Path("/")
        return base / "etc/frp/client-identity.key"
    return path


def _identity_mac_path(root: Optional[str] = None) -> Path:
    path = v24.agent_identity_mac_path(root)
    if path is None:
        base = Path(root) if root else Path("/")
        return base / "etc/frp/client-identity.mac"
    return path


def _canonical_operation(method: str, path: str) -> Optional[tuple[str, str]]:
    parsed = urlparse(path).path or path
    method_u = str(method or "").upper()
    if method_u == "GET" and parsed == "/v1/catalog":
        return MGMT.MGMT_OP_CATALOG_READ, parsed
    if method_u == "POST" and parsed in ("/v1/remote-services", "/v1/web-publications"):
        return MGMT.MGMT_OP_REMOTE_SERVICE_SET, parsed
    if method_u == "POST" and parsed == "/v1/remote-services-status":
        return MGMT.MGMT_OP_REMOTE_SERVICE_STATUS, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/review":
        return MGMT.MGMT_OP_WEB_RELAY_REVIEW, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/session":
        return MGMT.MGMT_OP_WEB_RELAY_RESERVE, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/material":
        return MGMT.MGMT_OP_WEB_RELAY_MATERIAL, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/promote":
        return MGMT.MGMT_OP_WEB_RELAY_PROMOTE, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/renew":
        return MGMT.MGMT_OP_WEB_RELAY_RENEW, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/status":
        return MGMT.MGMT_OP_WEB_RELAY_STATUS, parsed
    if method_u == "POST" and parsed == "/v1/web-relay/revoke":
        return MGMT.MGMT_OP_WEB_RELAY_REVOKE, parsed
    if method_u == "POST" and parsed == "/v1/agent-lifecycle":
        return MGMT.MGMT_OP_AGENT_LIFECYCLE, parsed
    if method_u == "DELETE" and parsed.startswith(("/v1/remote-services/", "/v1/web-publications/")):
        name = parsed.split("/", 3)[3]
        if not name or "/" in name:
            return None
        return MGMT.MGMT_OP_REMOTE_SERVICE_DELETE, parsed
    if method_u == "POST" and parsed == "/v1/ai-jobs/claim":
        return MGMT.MGMT_OP_AI_JOB_CLAIM, parsed
    if method_u == "POST" and parsed == "/v1/ai-jobs/complete":
        return MGMT.MGMT_OP_AI_JOB_COMPLETE, parsed
    if method_u == "POST" and parsed == "/v1/install-grant":
        return MGMT.MGMT_OP_INSTALL_GRANT_OPEN, parsed
    if method_u == "POST" and parsed == "/v1/install-grant/close":
        return MGMT.MGMT_OP_INSTALL_GRANT_CLOSE, parsed
    return None


def _sign_request_headers(method: str, url: str, body: bytes, root: Optional[str] = None) -> dict:
    identity = _agent_identity(root)
    machine_id = str(identity.get("machine_id") or "").strip()
    if not machine_id:
        raise MgmtSyncError(AUTH_REJECTED)
    key_path = _identity_key_path(root)
    try:
        signer = MGMT.management_request_signer(key_path)
    except Exception:
        raise MgmtSyncError(AUTH_REJECTED) from None
    parsed = urlparse(url)
    path = parsed.path or "/"
    bound = _canonical_operation(method, path)
    if bound is None:
        raise MgmtSyncError(
            "ERROR:\nUnsupported management operation.\n\nNo changes were applied."
        )
    op, canonical_path = bound
    ts = int(time.time())
    nonce = MGMT.new_nonce()
    message = MGMT.signed_message(
        machine_id, body, ts, nonce, op=op, method=method, path=canonical_path
    )
    signature = signer(message)
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Machine-Id": machine_id,
        "X-Timestamp": str(ts),
        "X-Mgmt-Nonce": nonce,
        "X-Mgmt-Signature": signature,
        "X-Mgmt-Auth": "1",
    }
    return headers


def _load_response_mac(root: Optional[str] = None) -> str:
    path = _identity_mac_path(root)
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _verify_response_mac(
    data: dict, root: Optional[str] = None, *, request_nonce: Optional[str] = None,
    require_key: bool = False,
) -> dict:
    """Authenticate a management response and bind it to the request that produced it.

    An enrolled Agent always has client-identity.mac, so a missing, empty or unreadable key is a
    repair failure, never "accept unsigned". Only hermetic test fixtures (DRLINK_TEST_ROOT) run
    without a key. The Server signs ``request_nonce`` (the nonce of the authenticated request)
    inside the response, so a response recorded for another request cannot be replayed here.
    """
    mac = _load_response_mac(root)
    if not mac:
        if not require_key and os.environ.get("DRLINK_TEST_ROOT"):
            data.pop("response_hmac", None)
            data.pop("request_nonce", None)
            return data
        raise MgmtSyncError(
            "ERROR:\nThis Managed Host has no usable management response key.\n\n"
            "Re-enroll or repair the Agent. No changes were applied."
        )
    received = str(data.pop("response_hmac", "") or "").strip()
    if not received:
        raise MgmtSyncError(
            "ERROR:\nThe DRLink Server management response was not authenticated.\n\n"
            "No changes were applied."
        )
    expected = MGMT.hmac_hex(mac, MGMT.canonical_json(data))
    if not hmac.compare_digest(received, expected):
        raise MgmtSyncError(
            "ERROR:\nThe DRLink Server management response failed integrity verification.\n\n"
            "No changes were applied."
        )
    bound = data.pop("request_nonce", None)
    if request_nonce is None or not isinstance(bound, str) or not hmac.compare_digest(bound, request_nonce):
        raise MgmtSyncError(
            "ERROR:\nThe DRLink Server management response does not belong to this request.\n\n"
            "No changes were applied."
        )
    return data


def _raise_http_auth_error(code: int, detail: str) -> None:
    text = str(detail or "").lower()
    if code in (401, 403) and "revoked" in text:
        raise MgmtSyncError(AUTH_REVOKED)
    if code in (401, 403) and ("nonce store full" in text or "nonce_store_full" in text):
        raise MgmtSyncError(AUTH_NONCE_BUSY)
    if code in (401, 403):
        raise MgmtSyncError(AUTH_REJECTED)
    raise MgmtSyncError(
        "ERROR:\nServer management request failed (%s).\n\n%s\n\nNo changes were applied."
        % (code, (detail or "").strip() or "request rejected")
    )


def _customer_proxy_for_management(root: Optional[str] = None):
    """Use saved Agent proxy or the explicit Zero-Touch first-hop setting.

    Zero-Touch runs before an Agent proxy store exists. Its generated installer
    exports DRLINK_CUSTOMER_PROXY for installer-owned requests; generic proxy
    environment variables must not silently change Direct mode.
    """
    import drlink_install_transport as install_transport
    proxy = install_transport.load_customer_proxy(root)
    if proxy is not None:
        return proxy
    explicit = str(os.environ.get("DRLINK_CUSTOMER_PROXY") or "").strip()
    if not explicit:
        return None
    try:
        return install_transport.parse_proxy_url(explicit)
    except install_transport.ProxyConfigError as exc:
        raise MgmtSyncError("ERROR:\n%s\n\nNo changes were applied." % exc) from None


def _management_opener(proxy, context):
    if AGENT_PROXY is None:
        if proxy is not None:
            raise MgmtSyncError("ERROR:\nCustomer proxy configuration cannot be loaded. No changes were applied.")
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
        )
    return AGENT_PROXY.build_opener(proxy, context)


_AGENT_TRANSPORT = threading.local()


class NativeManagementHTTPSConnection(http.client.HTTPSConnection):
    """Use native framing only over an established TLS session.

    Keep the stdlib CONNECT/handshake, header serialization, response parser
    and connection state machine. In particular, never send proxy credentials
    via the origin request or retry a failed native write.
    """
    def __init__(self, *args, native, **kwargs):
        self._native = native
        super().__init__(*args, **kwargs)

    def send(self, data):
        if isinstance(self.sock, ssl.SSLSocket) and isinstance(data, bytes):
            self._native.write(self.sock.send, data, self.sock)
        else:
            # Initial connection setup, CONNECT and non-byte compatibility
            # types use the canonical implementation before any native send.
            super().send(data)


class AgentManagementTransport:
    """Thread-owned, one-connection HTTPS runtime for the long-lived Agent.

    The same stdlib SSLContext and HTTP parser retain TLS, hostname and
    protocol authority. Rust transfers decrypted response frames. A signed
    exchange is sent once; neither a stale socket nor an HTTP error causes
    retry, redirect, alternate proxy or direct fallback.
    """
    def __init__(self, native):
        self.native = native
        self.key = None
        self.context = None
        self.connection = None
        self.idle_at = 0.0
        self._lock = threading.RLock()
        self._changed = threading.Condition(self._lock)
        self._stopped = False
        self._idle_worker = None

    def _retire(self):
        self.idle_at = 0.0
        self._changed.notify_all()
        connection, self.connection = self.connection, None
        if connection is not None:
            try:
                connection.close()
            except OSError as exc:
                _LOG.warning("management connection retirement failed (%s)", type(exc).__name__)

    def close(self):
        with self._lock:
            self._retire()
            self.context = None
            self.key = None

    def shutdown(self):
        with self._changed:
            self._stopped = True
            self.close()
            self._changed.notify_all()
        if self._idle_worker is not None:
            self._idle_worker.join()

    def _idle_loop(self):
        with self._changed:
            while not self._stopped:
                if self.connection is None or not self.idle_at:
                    self._changed.wait()
                    continue
                left = self.idle_at-time.monotonic()
                if left > 0:
                    self._changed.wait(left)
                else:
                    self._retire()

    def _fingerprint(self, url, root, proxy, headers):
        # Only explicit pinned trust supports context/session reuse.
        # Platform default trust and the explicit insecure lab override
        # are evaluated afresh for every connection.
        ca = allocator_ca_path(root)
        if ca is None or mgmt_insecure_tls_enabled():
            return None
        parsed = urlparse(url)
        paths = (ca, _identity_key_path(root), _identity_mac_path(root))
        try:
            digests = tuple((str(p.resolve()), hashlib.sha256(p.read_bytes()).digest()) for p in paths)
        except OSError:
            return None
        # Do not put credentials in logs, URLs, or the cache key repr.
        proxy_key = hashlib.sha256(proxy.url().encode()).digest() if proxy else None
        return (str(_agent_root(root).resolve()), parsed.hostname, parsed.port or 443,
                headers.get("X-Machine-Id"), digests, proxy_key)

    def prepare(self, url, root, proxy, headers):
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise MgmtSyncError("invalid management HTTPS origin")
        with self._lock:
            key = self._fingerprint(url, root, proxy, headers)
            if key is None or key != self.key:
                self.close()
                self.context = _tls_context(url, root)
                if key is not None and key != self._fingerprint(url, root, proxy, headers):
                    self.close()
                    raise MgmtSyncError("management trust material changed during context creation")
                self.key = key

    def exchange(self, method, url, payload, headers, root, proxy, timeout):
        parsed = urlparse(url)
        with self._lock:
            return self._exchange_locked(method, url, parsed, payload, headers, root, proxy, timeout)

    def _exchange_locked(self, method, url, parsed, payload, headers, root, proxy, timeout):
        key = self.key
        if key is not None and key != self._fingerprint(url, root, proxy, headers):
            self.close()
            raise OSError("management trust material changed before exchange")
        if self.connection is not None and self.idle_at and time.monotonic() >= self.idle_at:
            self._retire()
        self.idle_at = 0.0
        if self.connection is None:
            if proxy is None:
                conn = NativeManagementHTTPSConnection(parsed.hostname, parsed.port or 443,
                                                   timeout=timeout, context=self.context, native=self.native)
            else:
                conn = NativeManagementHTTPSConnection(proxy.host, proxy.port,
                                                   timeout=timeout, context=self.context, native=self.native)
                tunnel_headers = {}
                if proxy.authenticated:
                    token = base64.b64encode((proxy.username+":"+proxy.password).encode()).decode("ascii")
                    tunnel_headers["Proxy-Authorization"] = "Basic " + token
                conn.set_tunnel(parsed.hostname, parsed.port or 443, headers=tunnel_headers)
            self.connection = conn
        conn = self.connection
        try:
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            # The original signed body and request-target are unchanged.
            # http.client uses the CONNECT origin as Host, and never
            # forwards Proxy-Authorization into the origin request.
            target = parsed.path or "/"
            if parsed.params:
                target += ";" + parsed.params
            if parsed.query:
                target += "?" + parsed.query
            conn.request(method, target, body=payload if method.upper() != "GET" else None,
                         headers=headers)
            resp = conn.getresponse()
            try:
                raw = self.native.read(resp, resp.length if not resp.chunked else None)
                status, reason, response_headers = resp.status, resp.reason, resp.headers
                reusable = (key is not None and not resp.will_close
                            and conn.sock is not None and 200 <= status < 300)
            finally:
                resp.close()
            if reusable:
                # Keep at most one connection for a short burst, then close
                # it even if the Agent is idle/executing a long job.
                self.idle_at = time.monotonic() + 1.0
                if self._idle_worker is None:
                    worker = threading.Thread(target=self._idle_loop, name="drlink-mgmt-idle", daemon=True)
                    worker.start()
                    self._idle_worker = worker
                self._changed.notify_all()
            else:
                self._retire()
            if not 200 <= status < 300:
                import io
                raise urllib.error.HTTPError(url,status,reason,response_headers,io.BytesIO(raw))
            return raw
        except BaseException:
            self._retire()
            raise


@contextmanager
def agent_management_transport():
    """Select the runtime before any signed exchange; scoped to AgentLoop."""
    from drlink_mcp_runtime import open_native_framed_stream
    native = open_native_framed_stream()
    previous = getattr(_AGENT_TRANSPORT,"session",None)
    session = AgentManagementTransport(native) if native is not None else None
    _AGENT_TRANSPORT.session = session
    try:
        yield session
    finally:
        _AGENT_TRANSPORT.session = previous
        if session is not None:
            session.shutdown()


def _request_json(
    method: str,
    url: str,
    body: Optional[dict] = None,
    *,
    root: Optional[str] = None,
    timeout: float = 8.0,
) -> dict:
    parsed_url = urlparse(url)
    path = parsed_url.path
    uei_claim = (method.upper() == 'POST' and path == '/v1/ai-jobs/claim'
                 and isinstance(body,dict) and 'execution' in body)
    if uei_claim and not _load_response_mac(root):
        raise MgmtSyncError('Account-bound execution requires an enrolled response key')
    relay_write = method.upper()=="POST" and path in ("/v1/web-relay/review","/v1/web-relay/session","/v1/web-relay/material","/v1/web-relay/status","/v1/web-relay/renew","/v1/web-relay/revoke","/v1/web-relay/promote")
    if relay_write:
        # Credential delivery must never use a lab insecure override, HTTP,
        # redirects or unsigned test-root compatibility responses.
        if (parsed_url.scheme!="https" or not parsed_url.hostname
                or parsed_url.username is not None or parsed_url.password is not None
                or parsed_url.params or parsed_url.query or parsed_url.fragment
                or mgmt_insecure_tls_enabled() or not _load_response_mac(root)):
            raise MgmtSyncError("Private relay requires verified HTTPS and an enrolled response key.")
        # The Server proves a complete frontend generation before it answers.
        # Giving up earlier would revoke a lease that is about to work.
        timeout = max(timeout, 60.0)
    pending_web_write = method.upper() != "GET" and (path == "/v1/web-publications" or path.startswith("/v1/web-publications/"))
    epoch_port_write = method.upper() != "GET" and isinstance(body,dict) and "expected_server_epoch" in body and (
        path == "/v1/remote-services" or path.startswith("/v1/remote-services/"))
    if pending_web_write or epoch_port_write:
        # Reviewed publication effects require an authenticated ownership
        # receipt. A missing local key is a preflight failure, not a reason
        # to send a mutation that this Agent cannot subsequently verify.
        # This also prevents the legacy unsigned test-root exception from
        # weakening the reviewed publication contract.
        if not _load_response_mac(root):
            raise MgmtSyncError("Reviewed publication write requires an enrolled response key. No changes were applied.")
    payload = b""
    if body is not None:
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    headers = _sign_request_headers(method, url, payload, root=root)
    req = urllib.request.Request(
        url,
        data=payload if method.upper() != "GET" else None,
        headers=headers,
        method=method,
    )
    session = getattr(_AGENT_TRANSPORT, 'session', None)
    # The rare credential exchange uses the bounded, no-redirect opener.
    native_https = not relay_write and session is not None and urlparse(url).scheme == 'https'
    ctx = None if native_https else _tls_context(url, root)
    if relay_write and (ctx is None or not ctx.check_hostname or ctx.verify_mode!=ssl.CERT_REQUIRED):
        raise MgmtSyncError("Private relay requires verified management TLS.")
    try:
        # AP-1: this Agent's saved customer proxy (if any) carries the call;
        # a failing proxy is an error, never a silent direct connection.
        customer_proxy = _customer_proxy_for_management(root)
    except Exception as exc:
        import drlink_install_transport as install_transport
        if not isinstance(exc, install_transport.ProxyConfigError):
            raise
        raise MgmtSyncError("ERROR:\n%s\n\nNo changes were applied." % exc) from None
    if native_https:
        if customer_proxy is not None and AGENT_PROXY is None:
            session.close()
            raise MgmtSyncError("ERROR:\nCustomer proxy configuration cannot be loaded. No changes were applied.")
        session.prepare(url, root, customer_proxy, headers)
    try:
        # build_opener(None, ctx) is a pinned direct connection: environment
        # proxy variables are never consulted, matching "not set (Direct)".
        if native_https:
            raw = session.exchange(method, url, payload, headers, root, customer_proxy, timeout)
        else:
            opener = _management_opener(customer_proxy, ctx)
            if relay_write:
                class _RejectRelayRedirect(urllib.request.HTTPRedirectHandler):
                    handler_order = 100
                    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                        raise urllib.error.HTTPError(req.full_url,code,"private relay redirect rejected",hdrs,fp)
                opener.add_handler(_RejectRelayRedirect())
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(32769) if relay_write else resp.read()
                if relay_write and len(raw)>32768:
                    raise ValueError("private relay response exceeds bound")
    except urllib.error.HTTPError as exc:
        if relay_write:
            # Never render, log or preserve a possible credential response body
            # in a diagnostic. A non-2xx receipt cannot prove non-issuance.
            exc.close()
            raise MgmtAmbiguousWriteError("Private relay request rejected or delivery uncertain; reconcile lease.") from None
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")
        except Exception:
            detail = str(exc)
        code = int(exc.code)
        parsed_error = ""
        parsed_error_class = ""
        try:
            payload = json.loads(detail)
            if isinstance(payload, dict):
                parsed_error = str(payload.get("error") or "")
                parsed_error_class = str(payload.get("error_class") or "")
        except Exception:
            parsed_error = ""
            parsed_error_class = ""
        if code in (401, 403):
            _raise_http_auth_error(code, parsed_error or detail)
        if (pending_web_write or epoch_port_write) and code >= 500:
            raise MgmtAmbiguousWriteError(
                "Reviewed publication write received Server/gateway error (%s); the change may have applied. Review Server state." % code
            ) from exc
        if code == 503 and parsed_error_class == "SERVER_BUSY":
            raise MgmtUnavailableError(
                "ERROR:\nDRLink Server management is temporarily busy.\n\n"
                "Retry the operation shortly. No changes were applied."
            ) from exc
        if method.upper() == "GET" and code in (502, 503, 504):
            raise MgmtUnavailableError(
                "ERROR:\nDRLink Server management is temporarily unavailable (%s).\n\n"
                "Retry after the Server management service recovers.\n\nNo changes were applied." % code
            ) from exc
        raise MgmtSyncError(
            "ERROR:\nServer management request failed (%s).\n\n%s\n\nNo changes were applied."
            % (code, (parsed_error or detail).strip() or exc.reason)
        ) from exc
    except Exception as exc:
        if relay_write:
            raise MgmtAmbiguousWriteError("Private relay delivery uncertain; reconcile lease.") from None
        if method.upper() != "GET":
            raise MgmtAmbiguousWriteError(
                "ERROR:\nDRLink Server management response was not received.\n\n"
                "The Server may have applied the requested change before the response was lost.\n"
                "The caller must verify or restore the previous Server state.\n\n"
                "%s" % exc
            ) from exc
        raise MgmtSyncError(
            "ERROR:\nDRLink Server management path is unreachable.\n\n%s\n\nNo changes were applied."
            % exc
        ) from exc
    mutating = method.upper() != "GET"
    if not raw:
        if native_https:
            session.close()
        if mutating:
            raise MgmtAmbiguousWriteError(
                "ERROR:\nDRLink Server returned an empty response after a management write.\n\n"
                "The Server may have applied the requested change.\n"
                "The caller must verify or restore the previous Server state."
            )
        return {}
    try:
        if relay_write:
            from frp_frontend import _unique_json
            data = json.loads(raw.decode("utf-8"),object_pairs_hook=_unique_json)
        else:
            data = json.loads(raw.decode("utf-8"))
    except (TypeError, UnicodeError, ValueError) as exc:
        if relay_write:
            raise MgmtAmbiguousWriteError("Private relay response invalid; retire or reconcile lease.") from None
        if native_https:
            session.close()
        if mutating:
            raise MgmtAmbiguousWriteError(
                "ERROR:\nDRLink Server returned an unreadable response after a management write.\n\n"
                "The Server may have applied the requested change.\n"
                "The caller must verify or restore the previous Server state."
            ) from exc
        raise MgmtSyncError(
            "ERROR:\nServer management response was not valid JSON.\n\nNo changes were applied."
        ) from exc
    if not isinstance(data, dict):
        if native_https:
            session.close()
        if mutating:
            raise MgmtAmbiguousWriteError(
                "ERROR:\nDRLink Server returned a malformed response after a management write.\n\n"
                "The Server may have applied the requested change.\n"
                "The caller must verify or restore the previous Server state."
            )
        raise MgmtSyncError(
            "ERROR:\nServer management response was malformed.\n\nNo changes were applied."
        )
    if relay_write and data.get("error"):
        raise MgmtAmbiguousWriteError("Private relay delivery uncertain; reconcile lease.")
    if (pending_web_write or epoch_port_write) and data.get("error"):
        if native_https:
            session.close()
        raise MgmtAmbiguousWriteError("Reviewed publication write returned an unexpected success-status error; review Server state.")
    if data.get("error"):
        if native_https:
            session.close()
        # A 2xx body with an error field is operational, not auth-class.
        # Only HTTP 401/403 (handled above) map to auth/re-enroll guidance.
        raise MgmtSyncError(
            "ERROR:\nServer management request failed.\n\n%s\n\nNo changes were applied."
            % str(data.get("error")).strip()
        )
    try:
        return _verify_response_mac(data, root=root, request_nonce=headers.get("X-Mgmt-Nonce"),
                                    **({"require_key":True} if relay_write or uei_claim
                                        or (path=="/v1/agent-lifecycle" and (
                                            any(k in data for k in ("port_web_retirement_intent","port_web_retirement_ack",
                                                "port_web_retirement_execute","port_web_retirement_result",
                                                "port_web_release_receipts","port_web_rollback_intent",
                                                "port_web_rollback_ack","port_web_rollback_generation",
                                                "port_web_rollback_generation_ack","port_web_rollback_registration_grant",
                                                "port_web_rollback_child_receipt","port_web_rollback_adoption",
                                                "port_web_rollback_adoption_receipt","port_web_rollback_restart","port_web_rollback_restart_ack",
                                                "port_web_rollback_restart_grant","port_web_rollback_restart_proof","port_web_rollback_restart_child",
                                                "port_web_rollback_restart_continuation","port_web_rollback_restart_continuation_receipt",
                                                "port_web_rollback_restart_continuation_superseded"))))
                                        else {}))
    except MgmtSyncError as exc:
        if relay_write:
            raise MgmtAmbiguousWriteError("Private relay response authentication failed; retire or reconcile lease.") from None
        if native_https:
            session.close()
        if mutating:
            raise MgmtAmbiguousWriteError(
                "ERROR:\nDRLink Server management response could not be authenticated after a write.\n\n"
                "The Server may have applied the requested change.\n"
                "The caller must verify or restore the previous Server state."
            ) from exc
        raise




def _validate_shared_relay_reservation_endpoint(lease):
    import re
    from frp_hostname import canonical_control_host,relay_control_tls_name
    endpoint=lease.get('control_endpoint')
    if (not isinstance(endpoint,dict) or set(endpoint)!={
            'control_host','control_port','control_tls_name','review_digest'}
            or not isinstance(endpoint['control_host'],str)
            or canonical_control_host(endpoint['control_host'])!=endpoint['control_host']
            or type(endpoint['control_port']) is not int or not 1<=endpoint['control_port']<=65535
            or endpoint['control_tls_name']!=relay_control_tls_name(lease['lease_id'],endpoint['control_host'])
            or not isinstance(endpoint['review_digest'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',endpoint['review_digest'])):
        raise ValueError('invalid shared relay reservation endpoint')
    return endpoint


def request_private_web_relay_review(*,root,managed=False,fenced=False):
    """Read the exact signed owner readiness; never reserve or activate."""
    import re
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment):
        raise MgmtSyncError("Private relay requires an exact verified HTTPS management origin.")
    owner=_agent_identity(root).get("machine_id")
    if not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner):
        raise MgmtSyncError("Private relay owner identity unavailable.")
    if type(managed) is not bool or type(fenced) is not bool or fenced and not managed:
        raise MgmtSyncError("Invalid private relay review protocol.")
    version=3 if fenced else 2 if managed else 1
    reply=_request_json("POST",base.rstrip("/")+"/v1/web-relay/review",
                        {"protocol_version":version},root=root)
    fields={"protocol_version","owner_id","server_epoch",
            "plan_digest","state","activation","route_count","retained_lease"}
    if managed:
        fields.add("managed_lifecycle")
    if fenced:
        fields.add("managed_next_sequence")
    if (not isinstance(reply,dict) or set(reply)!=fields or
            type(reply["protocol_version"]) is not int or reply["protocol_version"]!=version or
            managed and (type(reply["managed_lifecycle"]) is not bool or
                         not reply["managed_lifecycle"] and reply["state"]=="REVIEWED_INTENT") or
            reply["owner_id"]!=owner or not isinstance(reply["server_epoch"],str) or not reply["server_epoch"] or
            not isinstance(reply["plan_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",reply["plan_digest"]) or
            reply["state"] not in ("REVIEWED_INTENT","NOT_READY","RETIRE_REQUIRED") or
            reply["activation"]!="NOT_ACTIVE" or type(reply["route_count"]) is not int or
            not 0<=reply["route_count"]<=256 or
            (reply["state"]=="REVIEWED_INTENT" and reply["route_count"]==0)):
        raise MgmtSyncError("Private relay review receipt differs from owner scope.")
    if fenced and (reply["managed_lifecycle"] and (
            type(reply["managed_next_sequence"]) is not int or not 1<=reply["managed_next_sequence"]<=2**63-2)
            or not reply["managed_lifecycle"] and reply["managed_next_sequence"] is not None):
        raise MgmtSyncError("Managed relay attempt sequence invalid.")
    retained=reply["retained_lease"]
    if reply["state"]=="RETIRE_REQUIRED":
        if (not isinstance(retained,dict) or set(retained)!={"lease_id","owner_id","server_epoch","scope_digest","expires_at"}
                or retained["owner_id"]!=owner or not isinstance(retained["lease_id"],str)
                or not re.fullmatch(r"[0-9a-f]{32}",retained["lease_id"])
                or not isinstance(retained["scope_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",retained["scope_digest"])
                or not isinstance(retained["server_epoch"],str) or not retained["server_epoch"]
                or type(retained["expires_at"]) is not int or retained["expires_at"]<=0):
            raise MgmtSyncError("Private relay retained lease scope invalid.")
    elif retained is not None:
        raise MgmtSyncError("Unexpected retained private relay lease.")
    return reply


def request_private_web_relay_reservation(*,root,server_epoch,plan_digest,managed_attempt=None,renewable=False,replacement=None):
    """Reserve an already reviewed plan once through signed management.

    The caller supplies the reviewed epoch/digest. No automatic re-review,
    fallback, or retry after uncertain delivery.
    """
    import re
    if (not isinstance(server_epoch,str) or not server_epoch
            or not isinstance(plan_digest,str) or not re.fullmatch(r"[0-9a-f]{64}",plan_digest)):
        raise MgmtSyncError("Private relay reviewed plan scope invalid.")
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment):
        raise MgmtSyncError("Private relay requires an exact verified HTTPS management origin.")
    owner=_agent_identity(root).get("machine_id")
    if not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner):
        raise MgmtSyncError("Private relay owner identity unavailable.")
    body={"protocol_version":1,"server_epoch":server_epoch,"plan_digest":plan_digest}
    fields={"lease_id","state","expires_at","server_epoch","owner_id","scope_digest"}
    if type(renewable) is not bool or renewable and managed_attempt is None:
        raise MgmtSyncError("Renewal requires fenced managed reservation.")
    if managed_attempt is not None:
        from frp_frontend import _managed_relay_identity
        body.update(protocol_version=3 if renewable else 2,managed_attempt=_managed_relay_identity(managed_attempt))
        fields.add("managed_attempt")
    if renewable:
        fields.add("renew_until")
    if replacement is not None:
        from frp_frontend import _validate_web_relay_replacement
        replacement=_validate_web_relay_replacement(replacement)
        if not renewable or replacement["attempt"]!=managed_attempt:
            raise MgmtSyncError("Managed replacement attempt differs from reservation.")
        body.update(protocol_version=4,replacement=replacement)
        fields.add("replacement")
    response=_request_json("POST",base.rstrip("/")+"/v1/web-relay/session",body,root=root)
    if (not isinstance(response,dict) or set(response)-{"control_endpoint"}!=fields
            or managed_attempt is not None and response.get("managed_attempt")!=managed_attempt
            or replacement is not None and (response.get("replacement")!=replacement
                or response.get("lease_id")==replacement["predecessor_lease_id"]
                or response.get("scope_digest")==replacement["predecessor_scope_digest"])
            or response["state"]!="NOT_ACTIVE" or response["owner_id"]!=owner
            or response["server_epoch"]!=server_epoch
            or not isinstance(response["lease_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",response["lease_id"])
            or not isinstance(response["scope_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",response["scope_digest"])
            or type(response["expires_at"]) is not int or not int(time.time())<response["expires_at"]<=int(time.time())+3600):
        raise MgmtAmbiguousWriteError("Private relay reservation response invalid; reconcile lease.")
    if renewable and (type(response["renew_until"]) is not int
            or not int(time.time())<response["renew_until"]<response["expires_at"]
            or response["renew_until"]>int(time.time())+900):
        raise MgmtAmbiguousWriteError("Private relay operational deadline invalid.")
    if managed_attempt is not None:
        try:
            _managed_relay_identity(response["managed_attempt"])
        except (ValueError,TypeError,KeyError):
            raise MgmtAmbiguousWriteError("Managed relay reservation attempt invalid.") from None
        if "control_endpoint" not in response:
            raise MgmtAmbiguousWriteError("Managed relay requires signed shared control endpoint.")
        # Preserve the legacy exact lease/material contract after binding
        # the signed reservation reply to this operation.
        response=dict(response)
        del response["managed_attempt"]
    if "control_endpoint" in response:
        try:
            _validate_shared_relay_reservation_endpoint(response)
        except (TypeError,ValueError,KeyError):
            raise MgmtAmbiguousWriteError("Private relay reservation endpoint invalid; reconcile lease.") from None
    return response


def request_private_web_relay_material(*,root,lease,control_tls_name=None):
    """Internal Agent-side acquisition; no disk writes, startup or automatic retry.

    The reservation receipt must be the authenticated response to the owner's
    signed reservation request. The later qualified supervisor owns staging
    and cleanup. Failed/lost delivery never initiates a replacement lease.
    """
    import frp_frontend as frontend
    import re
    base=resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError("No Server management URL for private relay.")
    parsed=urlparse(base)
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment):
        raise MgmtSyncError("Private relay requires an exact verified HTTPS management origin.")
    owner=_agent_identity(root).get("machine_id")
    fields={"lease_id","state","expires_at","server_epoch","owner_id","scope_digest"}
    if (not isinstance(lease,dict) or set(lease)-{"control_endpoint","renew_until","replacement"}!=fields
            or lease["state"]!="NOT_ACTIVE"
            or not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner)
            or lease["owner_id"]!=owner
            or not isinstance(lease["lease_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",lease["lease_id"])
            or type(lease["expires_at"]) is not int
            or not int(time.time())<lease["expires_at"]<=int(time.time())+3600
            or not isinstance(lease["server_epoch"],str)
            or not isinstance(lease["scope_digest"],str)
            or not re.fullmatch(r"[0-9a-f]{64}",lease["scope_digest"])):
        raise MgmtSyncError("Private relay reservation scope mismatch.")
    if "renew_until" in lease and (type(lease["renew_until"]) is not int
            or not int(time.time())<lease["renew_until"]<=lease["expires_at"]):
        raise MgmtSyncError("Private relay operational deadline expired.")
    endpoint=None
    replacement=None
    try:
        if "replacement" in lease:
            replacement=frontend._validate_web_relay_replacement(lease["replacement"])
            if ("control_endpoint" not in lease or "renew_until" not in lease
                    or lease["lease_id"]==replacement["predecessor_lease_id"]
                    or lease["scope_digest"]==replacement["predecessor_scope_digest"]):
                raise ValueError("replacement material requires distinct signed shared lease")
        if "control_endpoint" in lease:
            endpoint=_validate_shared_relay_reservation_endpoint(lease)
            if control_tls_name is not None and control_tls_name!=endpoint["control_tls_name"]:
                raise ValueError("relay TLS identity differs from signed reservation")
            control_tls_name=endpoint["control_tls_name"]
        frontend._web_relay_tls_name(control_tls_name)
        key,csr=frontend.new_web_relay_agent_csr(owner,lease["lease_id"])
    except Exception:
        raise MgmtSyncError("Private relay local CSR preparation failed.") from None
    request={"protocol_version":1,"lease_id":lease["lease_id"],
             "server_epoch":lease["server_epoch"],"scope_digest":lease["scope_digest"],"csr_pem":csr}
    if endpoint is not None:
        request["control_review_digest"]=endpoint["review_digest"]
    if replacement is not None:
        request.update(protocol_version=2,replacement=replacement)
    response=_request_json("POST",base.rstrip("/")+"/v1/web-relay/material",request,root=root,
        **({"timeout":60.0} if replacement is not None else {}))
    try:
        if response.get("expires_at")!=lease["expires_at"]:
            raise ValueError("relay expiry mismatch")
        if "connection" not in response:
            raise ValueError("authenticated relay connection projection unavailable")
        if endpoint is not None and any(response["connection"].get(k)!=endpoint[k]
                for k in ("control_host","control_port","control_tls_name")):
            raise ValueError("relay connection differs from signed reservation")
        return frontend.validate_web_relay_agent_material(key,response,owner_id=owner,
            lease_id=lease["lease_id"],server_epoch=lease["server_epoch"],scope_digest=lease["scope_digest"],
            control_tls_name=control_tls_name,now=int(time.time()),replacement=replacement)
    except Exception:
        raise MgmtAmbiguousWriteError("Private relay material could not be validated; retire the lease.") from None



def cancel_managed_web_relay_attempt(*,root,server_epoch,plan_digest,managed_attempt,expected_owner,replacement=None):
    """Signed exact attempt fence; never sends a replacement reservation."""
    import re
    from frp_frontend import _managed_relay_identity
    attempt=_managed_relay_identity(managed_attempt)
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment):
        raise MgmtSyncError("Private relay requires an exact verified HTTPS management origin.")
    owner=_agent_identity(root).get("machine_id")
    if (not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner)
            or owner!=expected_owner
            or not isinstance(server_epoch,str) or not server_epoch
            or not isinstance(plan_digest,str) or not re.fullmatch(r"[0-9a-f]{64}",plan_digest)):
        raise MgmtSyncError("Managed relay cancellation scope invalid.")
    body={"protocol_version":2,"server_epoch":server_epoch,"plan_digest":plan_digest,
          "managed_attempt":attempt}
    if replacement is not None:
        from frp_frontend import _validate_web_relay_replacement
        replacement=_validate_web_relay_replacement(replacement)
        if replacement["attempt"]!=attempt:
            raise MgmtSyncError("Managed replacement cancellation attempt mismatch.")
        body.update(protocol_version=3,replacement=replacement)
    reply=_request_json("POST",base.rstrip("/")+"/v1/web-relay/revoke",body,root=root)
    expected={**body,"owner_id":owner,"state":"CANCELLED","activation":"NOT_ACTIVE"}
    if (not isinstance(reply,dict) or set(reply)!=set(expected)|{"lease_id","lease_retained"}
            or any(reply[k]!=v for k,v in expected.items())
            or type(reply["protocol_version"]) is not int
            or type(reply["lease_retained"]) is not bool
            or reply["lease_id"] is not None and (not isinstance(reply["lease_id"],str)
                or not re.fullmatch(r"[0-9a-f]{32}",reply["lease_id"]))
            or reply["lease_retained"] and reply["lease_id"] is None
            or replacement is not None and reply["lease_id"]==replacement["predecessor_lease_id"]):
        raise MgmtAmbiguousWriteError("Managed relay cancellation receipt invalid.")
    _managed_relay_identity(reply["managed_attempt"])
    return reply


def request_private_web_relay_renewal(*,root,lease):
    """Renew exactly the existing runtime, once, over verified management TLS."""
    import re
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    owner=_agent_identity(root).get("machine_id")
    now=int(time.time())
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment
            or not isinstance(lease,dict) or lease.get("owner_id")!=owner
            or not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner)
            or not isinstance(lease.get("lease_id"),str) or not re.fullmatch(r"[0-9a-f]{32}",lease["lease_id"])
            or not isinstance(lease.get("scope_digest"),str) or not re.fullmatch(r"[0-9a-f]{64}",lease["scope_digest"])
            or not isinstance(lease.get("server_epoch"),str) or not lease["server_epoch"]
            or type(lease.get("renew_until")) is not int or type(lease.get("expires_at")) is not int
            or not now<lease["renew_until"]<lease["expires_at"]<=now+3600):
        raise MgmtSyncError("Private relay renewal scope invalid.")
    body={"protocol_version":1,**{k:lease[k] for k in ("lease_id","server_epoch","scope_digest")},
          "expected_until":lease["renew_until"]}
    response=_request_json("POST",base.rstrip("/")+"/v1/web-relay/renew",body,root=root)
    expected={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest","expires_at")}
    expected.update(previous_until=lease["renew_until"],state="RENEWED",activation="NOT_ACTIVE")
    if (not isinstance(response,dict) or set(response)!=set(expected)|{"renew_until"}
            or any(response[k]!=v for k,v in expected.items())
            or type(response["renew_until"]) is not int
            or not lease["renew_until"]<response["renew_until"]<=min(lease["expires_at"],int(time.time())+900)):
        raise MgmtAmbiguousWriteError("Private relay renewal receipt invalid.")
    return {**lease,"renew_until":response["renew_until"]}


_CERTIFICATE_SUCCESSOR_FIELDS=frozenset(('certificate_review_digest','lease_set_digest',
    'successor_plan_digest','candidate_sha256'))


def _certificate_successor_fields(value):
    import re
    return (isinstance(value,dict) and set(value)==_CERTIFICATE_SUCCESSOR_FIELDS
            and all(isinstance(v,str) and re.fullmatch(r'[0-9a-f]{64}',v) for v in value.values()))


def request_private_web_certificate_successor(*,root,lease,candidate=None):
    """Read owner-only v5 status or send one exact consent, never activate."""
    import re
    from frp_frontend import _web_ingress_digest
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or '')
    owner=_agent_identity(root).get('machine_id')
    if (parsed.scheme!='https' or not parsed.hostname or parsed.path not in ('','/')
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment
            or not isinstance(lease,dict) or lease.get('owner_id')!=owner
            or not isinstance(owner,str) or not re.fullmatch(r'[0-9a-f]{32}',owner)
            or not isinstance(lease.get('lease_id'),str) or not re.fullmatch(r'[0-9a-f]{32}',lease['lease_id'])
            or not isinstance(lease.get('scope_digest'),str) or not re.fullmatch(r'[0-9a-f]{64}',lease['scope_digest'])
            or not isinstance(lease.get('server_epoch'),str) or not lease['server_epoch']
            or type(lease.get('expires_at')) is not int or lease['expires_at']<=int(time.time())
            or candidate is not None and not _certificate_successor_fields(candidate)):
        raise MgmtSyncError('Private relay certificate successor scope invalid.')
    body={'protocol_version':5,**{k:lease[k] for k in ('lease_id','server_epoch','scope_digest')}}
    path='/v1/web-relay/status' if candidate is None else '/v1/web-relay/promote'
    if candidate is not None:
        body.update(candidate)
    reply=_request_json('POST',base.rstrip('/')+path,body,root=root)
    expected={**body,'owner_id':owner,'activation':'NOT_ACTIVE'}
    if candidate is None:
        expected['expires_at']=lease['expires_at']
        fields={'original_plan_digest','effective_plan_digest','candidate','committed'}
        if (not isinstance(reply,dict) or set(reply)!=set(expected)|fields
                or any(reply[k]!=v for k,v in expected.items())
                or type(reply['protocol_version']) is not int
                or any(not isinstance(reply[k],str) or not re.fullmatch(r'[0-9a-f]{64}',reply[k])
                       for k in ('original_plan_digest','effective_plan_digest'))
                or any(reply[k] is not None and not _certificate_successor_fields(reply[k])
                       for k in ('candidate','committed'))
                or reply['committed'] is None and reply['effective_plan_digest']!=reply['original_plan_digest']
                or reply['committed'] is not None and reply['committed']['successor_plan_digest']!=reply['effective_plan_digest']
                or reply['candidate'] is not None and reply['candidate']['successor_plan_digest']==reply['effective_plan_digest']):
            raise MgmtSyncError('Private relay certificate status receipt invalid.')
    else:
        expected['state']='AUTHORIZED_NOT_ACTIVE'
        if (not isinstance(reply,dict) or set(reply)!=set(expected)|{'lease_digest','digest'}
                or any(reply[k]!=v for k,v in expected.items())
                or type(reply['protocol_version']) is not int
                or not isinstance(reply['lease_digest'],str) or not re.fullmatch(r'[0-9a-f]{64}',reply['lease_digest'])
                or reply['digest']!=_web_ingress_digest({k:v for k,v in reply.items() if k!='digest'})):
            raise MgmtAmbiguousWriteError('Private relay certificate consent receipt invalid.')
    return reply


def request_private_port_finalization(*,root,lease,candidate=None):
    """Protocol v6: exact signed read or consent, not a release operation."""
    return _request_private_port_transition_consent(root=root,lease=lease,candidate=candidate,rollback=False)


def request_private_rollback_publication(*,root,lease,candidate=None):
    """Protocol v7: exact signed rollback consent; never activate a Port."""
    return _request_private_port_transition_consent(root=root,lease=lease,candidate=candidate,rollback=True)


def _request_private_port_transition_consent(*,root,lease,candidate,rollback):
    import re
    from frp_frontend import valid_port_finalization_candidate,valid_rollback_publication_candidate,_web_ingress_digest
    validate_candidate=valid_rollback_publication_candidate if rollback else valid_port_finalization_candidate
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    owner=_agent_identity(root).get("machine_id")
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment or mgmt_insecure_tls_enabled()
            or not isinstance(lease,dict) or lease.get("owner_id")!=owner
            or not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner)
            or not isinstance(lease.get("lease_id"),str) or not re.fullmatch(r"[0-9a-f]{32}",lease["lease_id"])
            or not isinstance(lease.get("scope_digest"),str) or not re.fullmatch(r"[0-9a-f]{64}",lease["scope_digest"])
            or not isinstance(lease.get("server_epoch"),str) or not lease["server_epoch"]
            or type(lease.get("expires_at")) is not int or lease["expires_at"]<=int(time.time())
            or candidate is not None and not validate_candidate(candidate)):
        raise MgmtSyncError("Private Port finalization scope invalid.")
    body={"protocol_version":7 if rollback else 6,**{k:lease[k] for k in ("lease_id","server_epoch","scope_digest")}}
    path="/v1/web-relay/status" if candidate is None else "/v1/web-relay/promote"
    if candidate is not None:
        body.update(candidate)
    reply=_request_json("POST",base.rstrip("/")+path,body,root=root)
    expected={**body,"owner_id":owner,"activation":"NOT_ACTIVE"}
    if candidate is None:
        expected["expires_at"]=lease["expires_at"]
        fields=set(expected)|{"original_plan_digest","effective_plan_digest","candidate"}
        if (not isinstance(reply,dict) or set(reply) not in (fields,fields|{"committed"})
                or any(reply[k]!=v for k,v in expected.items()) or type(reply["protocol_version"]) is not int
                or any(not isinstance(reply[k],str) or not re.fullmatch(r"[0-9a-f]{64}",reply[k])
                    for k in ("original_plan_digest","effective_plan_digest"))
                or reply["candidate"] is not None and (not validate_candidate(reply["candidate"])
                    or reply["candidate"]["prior_plan_digest"]!=reply["effective_plan_digest"])
                or "committed" in reply and (not validate_candidate(reply["committed"])
                    or reply["candidate"] is not None
                    or reply["committed"]["successor_plan_digest"]!=reply["effective_plan_digest"])):
            raise MgmtSyncError("Private Port finalization status receipt invalid.")
    else:
        expected["state"]="AUTHORIZED_NOT_ACTIVE"
        if (not isinstance(reply,dict) or set(reply)!=set(expected)|{"lease_digest","claim_id","digest"}
                or any(reply[k]!=v for k,v in expected.items()) or type(reply["protocol_version"]) is not int
                or not isinstance(reply["lease_digest"],str) or not re.fullmatch(r"[0-9a-f]{64}",reply["lease_digest"])
                or not isinstance(reply["claim_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",reply["claim_id"])
                or reply["digest"]!=_web_ingress_digest({k:v for k,v in reply.items() if k!="digest"})):
            raise MgmtAmbiguousWriteError("Private Port finalization consent receipt invalid.")
    return reply


def request_private_web_relay_promotion(*,root,lease,promote=False):
    """One signed mutation, or a distinct read-only exact successor status."""
    import re
    from frp_frontend import _validate_web_relay_replacement
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    owner=_agent_identity(root).get("machine_id")
    if (type(promote) is not bool or parsed.scheme!="https" or not parsed.hostname
            or parsed.path not in ("","/") or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment
            or not isinstance(lease,dict) or lease.get("owner_id")!=owner
            or not isinstance(owner,str) or not re.fullmatch(r"[0-9a-f]{32}",owner)
            or not isinstance(lease.get("lease_id"),str) or not re.fullmatch(r"[0-9a-f]{32}",lease["lease_id"])
            or not isinstance(lease.get("scope_digest"),str) or not re.fullmatch(r"[0-9a-f]{64}",lease["scope_digest"])
            or not isinstance(lease.get("server_epoch"),str) or not lease["server_epoch"]
            or type(lease.get("expires_at")) is not int or type(lease.get("renew_until")) is not int):
        raise MgmtSyncError("Private relay promotion scope invalid.")
    try:
        link=_validate_web_relay_replacement(lease.get("replacement"))
        if lease["lease_id"]==link["predecessor_lease_id"] or lease["scope_digest"]==link["predecessor_scope_digest"]:
            raise ValueError("promotion identity collision")
    except (ValueError,TypeError,KeyError):
        raise MgmtSyncError("Private relay promotion pair invalid.") from None
    body={"protocol_version":4,**{k:lease[k] for k in ("lease_id","server_epoch","scope_digest")},
          "replacement":link}
    path="/v1/web-relay/promote" if promote else "/v1/web-relay/status"
    reply=_request_json("POST",base.rstrip("/")+path,body,root=root,timeout=60.0)
    expected={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest","expires_at","replacement")}
    expected.update(protocol_version=4,activation="NOT_ACTIVE")
    if (not isinstance(reply,dict) or set(reply)!=set(expected)|{
            "renew_until","phase","promotion_state","selection_digest","ready_routes"}
            or any(reply[k]!=v for k,v in expected.items())
            or type(reply["protocol_version"]) is not int
            or reply["phase"] not in ("RESERVED","RETIRING")
            or type(reply["renew_until"]) is not int
            or not lease["renew_until"]<=reply["renew_until"]<=lease["expires_at"]
            or reply["promotion_state"] not in ("UNVERIFIED","SERVING","SETTLED")):
        raise MgmtAmbiguousWriteError("Private relay promotion response scope mismatch.")
    routes=reply["ready_routes"]
    confirmed=reply["promotion_state"]!="UNVERIFIED"
    digest=reply["selection_digest"]
    if (not isinstance(routes,list) or len(routes)>256
            or any(not isinstance(r,dict) or set(r)!={"publication_id","generation"}
                or not isinstance(r["publication_id"],str) or not 0<len(r["publication_id"])<=128
                or type(r["generation"]) is not int or r["generation"]<1 for r in routes)
            or len({r["publication_id"] for r in routes})!=len(routes)
            or confirmed!=bool(routes)
            or confirmed and (reply["phase"]!="RESERVED" or not isinstance(digest,str)
                or not re.fullmatch(r"[0-9a-f]{64}",digest))
            or not confirmed and digest is not None):
        raise MgmtAmbiguousWriteError("Private relay promotion observation invalid.")
    return reply


def request_private_web_relay_lease_action(*,root,lease,action,observe_ingress=False,observe_preparation=False):
    """Use the existing authenticated transport; never infer current from cache."""
    import re
    if (action not in ("status","revoke") or type(observe_ingress) is not bool
            or type(observe_preparation) is not bool or observe_ingress and observe_preparation
            or (observe_ingress or observe_preparation) and action!="status"):
        raise MgmtSyncError("Unknown private relay lease action.")
    base=resolve_mgmt_base_url(root)
    parsed=urlparse(base or "")
    if (parsed.scheme!="https" or not parsed.hostname or parsed.path not in ("","/")
            or parsed.username is not None or parsed.password is not None
            or parsed.params or parsed.query or parsed.fragment):
        raise MgmtSyncError("Private relay requires an exact verified HTTPS management origin.")
    owner=_agent_identity(root).get("machine_id")
    if (not isinstance(lease,dict) or lease.get("owner_id")!=owner
            or not isinstance(lease.get("lease_id"),str) or not re.fullmatch(r"[0-9a-f]{32}",lease["lease_id"])
            or not isinstance(lease.get("scope_digest"),str) or not re.fullmatch(r"[0-9a-f]{64}",lease["scope_digest"])
            or not isinstance(lease.get("server_epoch"),str) or type(lease.get("expires_at")) is not int):
        raise MgmtSyncError("Private relay lease scope mismatch.")
    body={"protocol_version":2 if observe_ingress else 1,**{k:lease[k] for k in ("lease_id","server_epoch","scope_digest")}}
    if observe_preparation:
        from frp_frontend import _validate_web_relay_replacement
        try:
            link=_validate_web_relay_replacement(lease.get("replacement"))
            if (lease["lease_id"]==link["predecessor_lease_id"]
                    or lease["scope_digest"]==link["predecessor_scope_digest"]):
                raise ValueError("replacement status identity collision")
        except (ValueError,TypeError,KeyError):
            raise MgmtSyncError("Private relay preparation scope mismatch.") from None
        body.update(protocol_version=3,replacement=link)
    response=_request_json("POST",base.rstrip("/")+"/v1/web-relay/"+action,body,root=root,
        **({"timeout":60.0} if observe_preparation else {}))
    expected={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest","expires_at")}
    fields=set(expected)|{"phase","authority_current","runtime_claimed","activation"}
    if observe_ingress:
        fields|={"protocol_version","ingress_state","ready_routes"}
    if observe_preparation:
        fields|={"protocol_version","replacement","preparation_current","preparation_state","ready_routes"}
    if (not isinstance(response,dict) or set(response)!=fields
            or any(response[k]!=v for k,v in expected.items())
            or type(response["authority_current"]) is not bool
            or type(response["runtime_claimed"]) is not bool
            or response["phase"] not in ("RESERVED","RETIRING")
            or response["activation"]!="NOT_ACTIVE"
            or (response["phase"]=="RETIRING" and response["authority_current"])
            or (action=="revoke" and response["phase"]!="RETIRING")):
        raise MgmtAmbiguousWriteError("Private relay lease response scope mismatch.")
    if observe_ingress or observe_preparation:
        routes=response["ready_routes"]
        state=response["preparation_state"] if observe_preparation else response["ingress_state"]
        ready_state="PREPARED" if observe_preparation else "INGRESS_READY"
        authority=response["preparation_current"] if observe_preparation else response["authority_current"]
        if (type(response["protocol_version"]) is not int or response["protocol_version"]!=body["protocol_version"]
                or observe_preparation and (response["replacement"]!=link
                    or type(authority) is not bool or response["authority_current"]
                    or authority and (not response["runtime_claimed"] or response["phase"]!="RESERVED"))
                or state not in (ready_state,"UNVERIFIED")
                or not isinstance(routes,list) or len(routes)>256
                or any(not isinstance(r,dict) or set(r)!={"publication_id","generation"}
                    or not isinstance(r["publication_id"],str) or not r["publication_id"]
                    or len(r["publication_id"])>128 or type(r["generation"]) is not int
                    or r["generation"]<1 for r in routes)
                or len({r["publication_id"] for r in routes})!=len(routes)
                or (state==ready_state)!=bool(routes)
                or routes and (not authority or not response["runtime_claimed"]
                               or response["phase"]!="RESERVED")):
            raise MgmtSyncError("Private relay ingress observation invalid.")
    return response


def fetch_server_catalog(root: Optional[str] = None) -> dict:
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for catalog synchronization.\n\n"
            "No changes were applied."
        )
    # Catalog reads can wait for a network timeout before an offline edit can
    # decide whether cached state is sufficient. Keep terminal users informed,
    # without adding output to machine consumers or changing error classes.
    terminal = sys.stderr.isatty()
    if terminal:
        print("Checking Server catalog (request timeout: 8 seconds)...", file=sys.stderr, flush=True)
    try:
        catalog = _request_json("GET", base + "/v1/catalog", root=root, timeout=8.0)
    except Exception:
        if terminal:
            print("Server catalog request failed.", file=sys.stderr, flush=True)
        raise
    if terminal:
        print("Server catalog received.", file=sys.stderr, flush=True)
    return catalog


def _pending_web_base(root, expected_epoch, *, require_assigned_hostname=False, require_selector=False, require_prior_selector=False,
                      require_origin_intent=False):
    # A live authenticated capability is required. A distinct endpoint avoids
    # silent downgrade to a legacy Server that ignores unknown JSON fields.
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError("No Server management URL for pending FQDN publication")
    if not _load_response_mac(root):
        raise MgmtSyncError("Pending FQDN publication requires an enrolled response key")
    catalog = fetch_server_catalog(root=root)
    if type(catalog.get("pendingWebPublicationCAS")) is not int or catalog["pendingWebPublicationCAS"] != 1:
        raise MgmtSyncError("Server does not support pending FQDN publication protocol")
    if require_selector and (type(catalog.get("pendingWebSelectorCAS")) is not int or catalog["pendingWebSelectorCAS"] != 1):
        raise MgmtSyncError("Server does not support atomic FQDN selector review")
    if require_origin_intent and (type(catalog.get("pendingWebOriginIntent")) is not int or catalog["pendingWebOriginIntent"]!=1):
        raise MgmtSyncError("Server does not support reviewed web origin intent")
    if require_prior_selector and (type(catalog.get("pendingWebPriorSelectorCAS")) is not int or catalog["pendingWebPriorSelectorCAS"] != 1):
        raise MgmtSyncError("Server does not support atomic prior FQDN selector review")
    if require_assigned_hostname and (type(catalog.get("pendingWebAssignedHostname")) is not int
                                      or catalog["pendingWebAssignedHostname"] != 1):
        raise MgmtSyncError("Server does not support exact automatic FQDN restoration")
    if not isinstance(expected_epoch,str) or not expected_epoch or catalog.get("pendingWebPublicationEpoch") != expected_epoch:
        raise MgmtSyncError("PUBLICATION_CONFLICT: Server epoch changed; review current publication")
    return base


def reserve_pending_web_on_server(*, root=None, name, destination, service, enabled,
                                  expected_publication_version, expected_server_epoch, application=None,
                                  hostname=None, public_scheme=None, tls_mode=None, assigned_hostname=None, expected_selector=None,
                                  expected_prior_selector=None, origin_fields=None, origin_contract=False):
    expected = _parse_expected_publication_version(expected_publication_version)
    body = {"protocol_version":1,"name":name,"destination":destination,"service":service,
            "enabled":enabled,"expected_publication_version":expected,
            "expected_server_epoch":expected_server_epoch}
    for key,value in (("application",application),("hostname",hostname),
                      ("public_scheme",public_scheme),("tls_mode",tls_mode),
                      ("assigned_hostname",assigned_hostname)):
        if value is not None:
            body[key] = value
    if expected_selector is not None:
        body["expected_selector"] = validate_pending_web_selector_review(expected_selector)
    if expected_prior_selector is not None:
        body["expected_prior_selector"] = validate_pending_web_selector_review(expected_prior_selector)
    if origin_fields is not None or origin_contract:
        body["origin_contract"]=1
        if origin_fields is not None:
            body["origin_fields"]=origin_fields
    base = _pending_web_base(root, expected_server_epoch, require_assigned_hostname=assigned_hostname is not None,
                             require_selector=expected_selector is not None, require_prior_selector=expected_prior_selector is not None,
                             require_origin_intent="origin_contract" in body)
    return _request_json("POST", base+"/v1/web-publications", body, root=root)


def cancel_pending_web_on_server(*, root=None, name, expected_publication_version, expected_server_epoch,
                                 expected_prior_selector=None, origin_contract=False):
    expected = _parse_expected_publication_version(expected_publication_version)
    if expected["id"] is None:
        raise MgmtSyncError("Cancellation requires an observed publication identity")
    body = {"protocol_version":1,"expected_publication_version":expected,
            "expected_server_epoch":expected_server_epoch}
    if expected_prior_selector is not None:
        body["expected_prior_selector"] = validate_pending_web_selector_review(expected_prior_selector)
    if origin_contract:
        body["origin_contract"]=1
    return _request_json("DELETE", _pending_web_base(root, expected_server_epoch,
                         require_prior_selector=expected_prior_selector is not None,
                         require_origin_intent=origin_contract)+"/v1/web-publications/"+quote(name,safe=""),
                         body, root=root)


def upsert_remote_service_on_server(
    *,
    root: Optional[str] = None,
    name: str,
    destination: str,
    service: str,
    enabled: bool,
    pool_class: str,
    target_host: str,
    target_port: int,
    target_mode: str,
    public_hostname: Optional[str] = None,
    preserve_endpoint_port: Optional[int] = None,
    runtime_verified: bool = False,
    destination_client_id: Optional[str] = None,
    managed_request: Optional[dict] = None,
    expected_version: Optional[dict] = None,
    expected_epoch: Optional[str] = None,
    expected_selector: Optional[dict] = None,
    exact_port: bool = False,
) -> dict:
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for Remote Service allocation.\n\n"
            "No changes were applied."
        )
    body = {
        "name": name,
        "destination": destination,
        "service": service,
        "enabled": bool(enabled),
        "pool_class": pool_class,
        "target_host": target_host,
        "target_port": int(target_port),
        "target_mode": target_mode,
        "runtime_verified": bool(runtime_verified),
    }
    if destination_client_id:
        body["destination_client_id"] = str(destination_client_id)
    if public_hostname is not None:
        body["public_hostname"] = str(public_hostname)
    if preserve_endpoint_port is not None:
        body["preserve_endpoint_port"] = int(preserve_endpoint_port)
    if managed_request is not None:
        body["managed_request"] = managed_request
    if expected_epoch is not None:
        body["expected_server_epoch"] = expected_epoch
        body["expected_publication_version"] = _parse_expected_publication_version(expected_version)
        body["expected_selector"] = validate_pending_web_selector_review(expected_selector,allow_fixed=True)
        if exact_port:
            body["require_exact_endpoint_port"] = True
    return _request_json("POST", base + "/v1/remote-services", body, root=root)


def report_remote_service_status_on_server(
    *,
    root: Optional[str] = None,
    services: list,
) -> dict:
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for Remote Service status.\n\n"
            "No changes were applied."
        )
    body = {"services": list(services or [])}
    return _request_json("POST", base + "/v1/remote-services-status", body, root=root)


def report_agent_lifecycle_on_server(
    *, root: Optional[str] = None, state: str = "connected",
    remote_service_results: Optional[list] = None, port_retirement_ack: Optional[dict] = None,
    port_retirement_result: Optional[dict] = None, port_rollback_ack: Optional[dict] = None,
    port_rollback_generation_ack: Optional[dict] = None, port_rollback_child_receipt: Optional[dict] = None,
    port_rollback_adoption_receipt: Optional[dict] = None, port_rollback_restart_ack: Optional[dict] = None,
    port_rollback_restart_proof: Optional[dict] = None, port_rollback_restart_child: Optional[dict] = None,
    port_rollback_restart_continuation_receipt: Optional[dict] = None
) -> dict:
    """Report signed Agent presence independently from AI job polling."""
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for Agent lifecycle.\n\n"
            "No changes were applied."
        )
    lifecycle = str(state or "").strip().lower()
    if lifecycle not in ("connected", "disconnected"):
        raise MgmtSyncError("Agent lifecycle state must be connected or disconnected")
    body = {"state": lifecycle, "remote_service_capabilities": list(v24.MANAGED_REQUEST_CAPABILITIES)}
    if remote_service_results is not None:
        body["remote_service_results"] = remote_service_results
    parsed=urlparse(base)
    retirement_capable=(lifecycle=="connected" and parsed.scheme=="https"
        and bool(parsed.hostname) and not mgmt_insecure_tls_enabled() and bool(_load_response_mac(root)))
    release_intents=[]
    if retirement_capable:
        body["port_web_retirement_v1"]=True
        body["port_web_rollback_observation_v1"]=True
        body["port_web_rollback_generation_v1"]=True
        body["port_web_rollback_registration_v1"]=True
        body["port_web_rollback_adoption_v1"]=True
        body["port_web_rollback_restart_v1"]=True
        body["port_web_rollback_restart_registration_v1"]=True
        body["port_web_rollback_restart_continuation_v1"]=True
        from frp_frontend import requested_agent_port_releases
        release_intents=requested_agent_port_releases(root)
        if release_intents:
            body["port_web_release_intents"]=release_intents
            body["port_web_release_epoch_v2"]=True
    if port_retirement_ack is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port retirement requires authenticated HTTPS lifecycle")
        body["port_web_retirement_ack"]=port_retirement_ack
    # Capability is protocol support, not a live process claim. The actual
    # execution path independently verifies the installed supervisor.
    if retirement_capable and sys.platform.startswith("linux") and (not root or str(root).rstrip("/")==""):
        body["port_web_retirement_execution_v1"]=True
    if port_retirement_result is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port retirement result requires authenticated HTTPS lifecycle")
        body["port_web_retirement_result"]=port_retirement_result
    if port_rollback_ack is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port rollback observation requires authenticated HTTPS lifecycle")
        body["port_web_rollback_ack"]=port_rollback_ack
    if port_rollback_generation_ack is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port rollback generation requires authenticated HTTPS lifecycle")
        body["port_web_rollback_generation_ack"]=port_rollback_generation_ack
    if port_rollback_child_receipt is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port rollback child receipt requires authenticated HTTPS lifecycle")
        body["port_web_rollback_child_receipt"]=port_rollback_child_receipt
    if port_rollback_adoption_receipt is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port rollback adoption receipt requires authenticated HTTPS lifecycle")
        body["port_web_rollback_adoption_receipt"]=port_rollback_adoption_receipt
    if port_rollback_restart_ack is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port restart observation requires authenticated HTTPS lifecycle")
        body["port_web_rollback_restart_ack"]=port_rollback_restart_ack
    if port_rollback_restart_proof is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port restart registration requires authenticated HTTPS lifecycle")
        body["port_web_rollback_restart_proof"]=port_rollback_restart_proof
    if port_rollback_restart_child is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port restart child receipt requires authenticated HTTPS lifecycle")
        body["port_web_rollback_restart_child"]=port_rollback_restart_child
    if port_rollback_restart_continuation_receipt is not None:
        if not retirement_capable:
            raise MgmtSyncError("Port restart continuation requires authenticated HTTPS lifecycle")
        body["port_web_rollback_restart_continuation_receipt"]=port_rollback_restart_continuation_receipt
    response = _request_json("POST", base + "/v1/agent-lifecycle", body, root=root)
    if any(k in response for k in ("port_web_retirement_intent","port_web_retirement_ack",
            "port_web_retirement_execute","port_web_retirement_result")) and not retirement_capable:
        raise MgmtSyncError("Unexpected Port retirement directive")
    if any(k in response for k in ("port_web_rollback_intent","port_web_rollback_ack")):
        from frp_frontend import _validate_port_rollback_intent,_validate_port_rollback_ack
        try:
            if (not retirement_capable or "epoch_v1" not in response.get("remote_service_negotiated",[])
                    or not isinstance(response.get("server_epoch"),str)):
                raise ValueError("rollback requires negotiated authenticated epoch")
            intent=_validate_port_rollback_intent(response.get("port_web_rollback_intent"))
            if intent["server_epoch"]!=response["server_epoch"]:
                raise ValueError("rollback intent epoch changed")
            if "port_web_rollback_ack" in response:
                _validate_port_rollback_ack(response["port_web_rollback_ack"],intent)
            if port_rollback_ack is not None and response.get("port_web_rollback_ack")!=port_rollback_ack:
                raise ValueError("rollback acknowledgement changed")
        except (ValueError,TypeError,KeyError) as exc:
            raise MgmtSyncError("Unexpected Port rollback observation") from exc
    if any(k in response for k in ("port_web_rollback_generation","port_web_rollback_generation_ack",
            "port_web_rollback_registration_grant","port_web_rollback_child_receipt")):
        from frp_frontend import (_validate_port_rollback_generation,_validate_port_rollback_generation_ack,
            _validate_port_rollback_registration_grant,_validate_port_rollback_child_receipt)
        try:
            if (not retirement_capable or "epoch_v1" not in response.get("remote_service_negotiated",[])):
                raise ValueError("rollback generation requires authenticated epoch")
            stage=_validate_port_rollback_generation(response.get("port_web_rollback_generation"))
            if stage["intent"]["server_epoch"]!=response.get("server_epoch"):
                raise ValueError("rollback generation epoch changed")
            if "port_web_rollback_generation_ack" in response:
                _validate_port_rollback_generation_ack(response["port_web_rollback_generation_ack"],stage)
            if (port_rollback_generation_ack is not None and
                    response.get("port_web_rollback_generation_ack")!=port_rollback_generation_ack):
                raise ValueError("rollback generation observation changed")
            if "port_web_rollback_registration_grant" in response:
                if body.get("port_web_rollback_registration_v1") is not True:
                    raise ValueError("rollback registration capability not negotiated")
                _validate_port_rollback_registration_grant(response["port_web_rollback_registration_grant"],
                    {"stage":stage,"ack":response.get("port_web_rollback_generation_ack")})
            if "port_web_rollback_child_receipt" in response:
                if port_rollback_child_receipt is None or response["port_web_rollback_child_receipt"]!=port_rollback_child_receipt:
                    raise ValueError("rollback child receipt changed")
                if "port_web_rollback_adoption" not in response:
                    _validate_port_rollback_child_receipt(port_rollback_child_receipt,{"stage":stage,
                        "ack":response.get("port_web_rollback_generation_ack"),"grant":response["port_web_rollback_registration_grant"]})
                # The adoption transition may have committed after this
                # signed receipt was sent. Exact MAC-authenticated echo is
                # sufficient; the local adoption ledger validates the lease.
        except (ValueError,TypeError,KeyError) as exc:
            raise MgmtSyncError("Unexpected Port rollback generation") from exc
    if "port_web_rollback_adoption" in response or "port_web_rollback_adoption_receipt" in response:
        # Full lease validation uses the exact retained local stage/grant.
        # Here require the negotiated authenticated epoch and exact echo.
        lease=response.get("port_web_rollback_adoption")
        if (not retirement_capable or body.get("port_web_rollback_adoption_v1") is not True
                or "epoch_v1" not in response.get("remote_service_negotiated",[])
                or not isinstance(lease,dict) or lease.get("server_epoch")!=response.get("server_epoch")
                or "port_web_rollback_registration_grant" in response
                or ("port_web_rollback_adoption_receipt" in response and
                    (port_rollback_adoption_receipt is None or
                     response["port_web_rollback_adoption_receipt"]!=port_rollback_adoption_receipt))):
            raise MgmtSyncError("Unexpected Port rollback adoption")
    if port_rollback_adoption_receipt is not None and response.get("port_web_rollback_adoption_receipt")!=port_rollback_adoption_receipt:
        raise MgmtSyncError("Port rollback adoption receipt not confirmed")
    if any(k in response for k in ("port_web_rollback_restart","port_web_rollback_restart_ack",
            "port_web_rollback_restart_grant","port_web_rollback_restart_proof","port_web_rollback_restart_child")):
        from frp_frontend import (validate_rollback_restart_request,validate_rollback_restart_ack,
            validate_rollback_restart_registration,validate_rollback_restart_registration_proof,validate_rollback_restart_child)
        try:
            req=validate_rollback_restart_request(response.get("port_web_rollback_restart"))
            if (not retirement_capable or body.get("port_web_rollback_restart_v1") is not True
                    or "epoch_v1" not in response.get("remote_service_negotiated",[])
                    or req["server_epoch"]!=response.get("server_epoch")
                    or any(k in response for k in ("port_web_rollback_registration_grant","port_web_rollback_adoption","port_web_rollback_generation"))):
                raise ValueError("rollback restart response authority changed")
            if "port_web_rollback_restart_ack" in response:
                validate_rollback_restart_ack(response["port_web_rollback_restart_ack"],req)
            if any(k in response for k in ("port_web_rollback_restart_grant","port_web_rollback_restart_proof","port_web_rollback_restart_child")):
                if body.get("port_web_rollback_restart_registration_v1") is not True:
                    raise ValueError("restart registration capability not negotiated")
                grant=validate_rollback_restart_registration(response["port_web_rollback_restart_grant"],req,
                    response["port_web_rollback_restart_ack"])
                if "port_web_rollback_restart_proof" in response:
                    validate_rollback_restart_registration_proof(response["port_web_rollback_restart_proof"],req,
                        response["port_web_rollback_restart_ack"],grant)
                if "port_web_rollback_restart_child" in response:
                    validate_rollback_restart_child(response["port_web_rollback_restart_child"],req,
                        response["port_web_rollback_restart_ack"],grant,response["port_web_rollback_restart_proof"])
                    if port_rollback_restart_child is None or response["port_web_rollback_restart_child"]!=port_rollback_restart_child:
                        raise ValueError("restart child receipt changed")
        except (ValueError,TypeError,KeyError) as exc:
            raise MgmtSyncError("Unexpected Port restart observation") from exc
    if port_rollback_restart_ack is not None and response.get("port_web_rollback_restart_ack")!=port_rollback_restart_ack:
        raise MgmtSyncError("Port restart acknowledgement not confirmed")
    if port_rollback_restart_proof is not None and response.get("port_web_rollback_restart_proof")!=port_rollback_restart_proof:
        raise MgmtSyncError("Port restart registration proof not confirmed")
    superseded=False
    if any(k in response for k in ("port_web_rollback_restart_continuation","port_web_rollback_restart_continuation_receipt",
            "port_web_rollback_restart_continuation_superseded")):
        from frp_frontend import validate_rollback_restart_request,validate_restart_continuation_receipt,_web_ingress_digest
        try:
            continuation=response["port_web_rollback_restart_continuation"]
            if (not retirement_capable or body.get("port_web_rollback_restart_continuation_v1") is not True
                    or "epoch_v1" not in response.get("remote_service_negotiated",[])
                    or not isinstance(continuation,dict) or set(continuation)!={"request","lease"}
                    or any(k in response for k in ("port_web_rollback_restart","port_web_rollback_restart_grant",
                        "port_web_rollback_registration_grant","port_web_rollback_adoption","port_web_rollback_generation"))):
                raise ValueError("conflicting restart continuation authority")
            req=validate_rollback_restart_request(continuation["request"])
            lease=continuation["lease"]
            if (req["server_epoch"]!=response.get("server_epoch") or not isinstance(lease,dict)
                    or lease.get("server_epoch")!=req["server_epoch"] or lease.get("activation")!="NOT_ACTIVE"):
                raise ValueError("restart continuation epoch changed")
            if "port_web_rollback_restart_continuation_receipt" in response:
                echoed=validate_restart_continuation_receipt(response["port_web_rollback_restart_continuation_receipt"],lease)
                if port_rollback_restart_continuation_receipt is None or echoed!=port_rollback_restart_continuation_receipt:
                    raise ValueError("restart continuation receipt changed")
            marker=response.get("port_web_rollback_restart_continuation_superseded")
            if marker is not None:
                if (not isinstance(marker,dict) or set(marker)!={"kind","receipt_digest"}
                        or "port_web_rollback_restart_continuation_receipt" in response):
                    raise ValueError("ambiguous restart continuation supersession")
                if marker["kind"]=="CHILD":
                    sent=port_rollback_restart_child
                    if (sent is None or port_rollback_restart_continuation_receipt is not None
                            or lease.get("sequence")!=1 or lease.get("previous_digest") is not None
                            or req["digest"]!=sent["request_digest"]
                            or lease.get("grant_digest")!=sent["observation"]["grant_digest"]):
                        raise ValueError("restart continuation child predecessor changed")
                elif marker["kind"]=="CONTINUATION":
                    sent=port_rollback_restart_continuation_receipt
                    if (sent is None or port_rollback_restart_child is not None
                            or lease.get("previous_digest")!=sent["lease_digest"]
                            or lease.get("grant_digest")!=sent["observation"]["grant_digest"]):
                        raise ValueError("restart continuation lease predecessor changed")
                else:
                    raise ValueError("unknown restart continuation supersession")
                if marker["receipt_digest"]!=_web_ingress_digest(sent):
                    raise ValueError("restart continuation predecessor receipt changed")
                superseded=True
        except (ValueError,TypeError,KeyError) as exc:
            raise MgmtSyncError("Unexpected Port restart continuation") from exc
    if port_rollback_restart_child is not None and not superseded and response.get("port_web_rollback_restart_child")!=port_rollback_restart_child:
        raise MgmtSyncError("Port restart child receipt not confirmed")
    if port_rollback_restart_continuation_receipt is not None and not superseded and response.get("port_web_rollback_restart_continuation_receipt")!=port_rollback_restart_continuation_receipt:
        raise MgmtSyncError("Port restart continuation receipt not confirmed")
    if "port_web_release_receipts" in response:
        receipts=response["port_web_release_receipts"]
        if (not retirement_capable or not release_intents or not isinstance(receipts,list)
                or len(receipts)>len(release_intents)
                or any(not isinstance(r,dict) or r.get("intent_digest") not in release_intents for r in receipts)
                or len({r["intent_digest"] for r in receipts})!=len(receipts)
                or any(type(r.get("version")) is not int or r["version"] not in (1,2)
                    or (r["version"]==2 and (
                        body.get("port_web_release_epoch_v2") is not True
                        or "epoch_v1" not in response.get("remote_service_negotiated",[])
                        or not isinstance(response.get("server_epoch"),str)
                        or not response["server_epoch"]
                        or r.get("server_epoch")!=response["server_epoch"])) for r in receipts)):
            raise MgmtSyncError("Unexpected Port release receipt")
    if "epoch_v1" in response.get("remote_service_negotiated", []):
        epoch = response.get("server_epoch")
        requests = response.get("remote_service_requests")
        if (not isinstance(epoch, str) or not epoch or not isinstance(requests, list)
                or any(not isinstance(r, dict) or r.get("epoch") != epoch for r in requests)):
            raise MgmtSyncError("Remote Service delivery epoch does not match the authenticated response.")
    return response


INSTALL_GRANT_NO_URL = (
    "ERROR:\nNo Server management URL is configured for an installation grant.\n\n"
    "No changes were applied."
)


def _install_os_family(root=None):
    """Return the normalized native package family without executing probes."""
    path = Path(root or "/") / "etc" / "os-release"
    values = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep and key in ("ID", "ID_LIKE", "VERSION_ID"):
                values[key] = value.strip().strip('"').strip("'").lower()
    except OSError as exc:
        _LOG.debug("os-release unavailable (%s)", type(exc).__name__)
    aliases = {
        "ubuntu": "ubuntu", "debian": "debian", "rocky": "rocky",
        "almalinux": "almalinux", "amzn": "amzn", "rhel": "rhel",
        "fedora": "fedora",
    }
    candidates = [values.get("ID", "")] + values.get("ID_LIKE", "").split()
    for item in candidates:
        if item in aliases:
            return aliases[item]
    raise MgmtSyncError("Cannot determine a supported OS family for the installation grant")


def open_install_grant_on_server(
    *, root: Optional[str] = None, repositories, lifetime_sec: Optional[int] = None,
    os_family: Optional[str] = None,
) -> dict:
    """Open a scoped, expiring installation grant for this Agent's downloads.

    The grant is authorized by the existing signed management channel and is
    served by the Server's existing Controlled Egress listener; the Agent never
    receives a general-purpose proxy and never falls back to a direct route.
    """
    repos = [str(item).strip() for item in (repositories or []) if str(item).strip()]
    if not repos:
        raise MgmtSyncError(
            "At least one repository host:port is required for an installation grant"
        )
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(INSTALL_GRANT_NO_URL)
    family = str(os_family or _install_os_family(root)).strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", family):
        raise MgmtSyncError("Invalid OS family for installation grant")
    body: dict = {"repositories": repos, "os_family": family}
    if lifetime_sec is not None:
        try:
            body["lifetime_sec"] = int(lifetime_sec)
        except (TypeError, ValueError):
            raise MgmtSyncError("Installation grant lifetime must be a whole number of seconds") from None
    grant = _request_json("POST", base + "/v1/install-grant", body, root=root)
    if not isinstance(grant, dict):
        raise MgmtSyncError("The Server did not return an installation grant")
    if not str(grant.get("session_secret") or ""):
        raise MgmtSyncError("The Server returned no authenticated installation session credential")
    parsed_base = urlparse(base)
    host = str(parsed_base.hostname or "").strip()
    port = int(parsed_base.port or (443 if parsed_base.scheme == "https" else 80))
    if parsed_base.scheme != "https" or not host or not 1 <= port <= 65535:
        raise MgmtSyncError("Installation transport requires the configured HTTPS management origin")
    resolved = dict(grant)
    resolved["management_url"] = "https://%s:%d" % (host, port)
    return resolved


def open_bootstrap_install_grant_on_server(
    *, root: Optional[str] = None, ticket: str, machine_id: str,
    os_family: Optional[str] = None,
) -> dict:
    """Open the one-time pre-enrollment grant using the bootstrap ticket."""
    presented = str(ticket or "").strip()
    machine = str(machine_id or "").strip()
    if not presented or not machine:
        raise MgmtSyncError("A bootstrap ticket and machine identity are required")
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(INSTALL_GRANT_NO_URL)
    family = str(os_family or _install_os_family(root)).strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", family):
        raise MgmtSyncError("Invalid OS family for the bootstrap installation grant")
    url = base + "/bootstrap/install-grant"
    body = json.dumps({
        "ticket": presented,
        "machine_id": machine,
        "os_family": family,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        proxy = _customer_proxy_for_management(root)
        with _management_opener(proxy, _tls_context(url, root)).open(req, timeout=8.0) as response:
            raw = response.read()
        grant = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8", errors="replace")
        except Exception:
            detail = ""
        raise MgmtSyncError("Bootstrap installation grant request failed (%s): %s" %
                            (exc.code, detail[:512])) from exc
    except Exception as exc:
        raise MgmtSyncError("Bootstrap installation grant request failed: %s" % exc) from exc
    if not isinstance(grant, dict) or not grant.get("grant_id") or not grant.get("session_secret"):
        raise MgmtSyncError("The Server did not return an authenticated bootstrap grant")
    parsed = urlparse(base)
    if parsed.scheme != "https" or not parsed.hostname:
        raise MgmtSyncError("Bootstrap installation transport requires management HTTPS")
    grant["management_url"] = "https://%s:%d" % (parsed.hostname, parsed.port or 443)
    return grant


def close_install_grant_on_server(*, root: Optional[str] = None, grant_id) -> dict:
    """Close one of this Agent's installation grants as soon as installing ends."""
    identifier = str(grant_id or "").strip()
    if not identifier:
        raise MgmtSyncError("An installation grant id is required to close a grant")
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(INSTALL_GRANT_NO_URL)
    return _request_json(
        "POST", base + "/v1/install-grant/close", {"grant_id": identifier}, root=root
    )


def installer_proxy_env(grant) -> dict:
    """Environment for installer-owned download processes only (no OS setting)."""
    url = str((grant or {}).get("proxy_url") or "").strip()
    if not url:
        raise MgmtSyncError("The installation grant carries no download endpoint")
    parsed = urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname or not parsed.port:
        raise MgmtSyncError("The installation grant endpoint must be http://host:port")
    if parsed.username or parsed.password:
        raise MgmtSyncError(
            "Installation grant endpoints never carry credentials in the URL"
        )
    endpoint = "http://%s:%d" % (parsed.hostname, int(parsed.port))
    return {name: endpoint for name in
            ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")}


def delete_remote_service_on_server(*, root: Optional[str] = None, name: str,
                                    expected_publication: Optional[dict] = None,
                                    managed_request: Optional[dict] = None,
                                    expected_version: Optional[dict] = None,
                                    expected_epoch: Optional[str] = None) -> dict:
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for Remote Service delete.\n\n"
            "No changes were applied."
        )
    body = {}
    if expected_publication is not None:
        body["expected_publication"] = expected_publication
    if managed_request is not None:
        body["managed_request"] = managed_request
    if expected_epoch is not None:
        body["expected_server_epoch"] = expected_epoch
        body["expected_publication_version"] = _parse_expected_publication_version(expected_version)
    return _request_json("DELETE", base + "/v1/remote-services/" + quote(name, safe=""),
                         body=body or None, root=root)


# Mirrors drlink_control_plane.MAX_CLAIM_WAIT_MS (the Server clamps again).
CLAIM_HOLD_MAX_MS = 25000
# The client waits this much longer than the hold before giving up.
CLAIM_HOLD_TIMEOUT_MARGIN_SECONDS = 10.0


def claim_ai_jobs_on_server(
    *, root: Optional[str] = None, limit: int = 4, wait_ms: int = 0, execution=None
) -> dict:
    """Claim queued AI jobs for this enrolled Managed Host via management auth.

    With ``wait_ms`` > 0 the Server holds an empty claim and answers the moment a
    job is queued (AUD-21 step 2). The request timeout is raised above the hold:
    a timed-out management POST is reported as an ambiguous write, and a claim
    that the Server answered after the client gave up would strand the job.
    """
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for AI job claim.\n\n"
            "No changes were applied."
        )
    body = {"limit": int(limit)}
    if execution is not None:
        body['execution'] = _normalize_uei_claim_report(execution)
    timeout = 8.0
    hold = max(0, min(int(wait_ms or 0), CLAIM_HOLD_MAX_MS))
    if hold:
        body["wait_ms"] = hold
        timeout = hold / 1000.0 + CLAIM_HOLD_TIMEOUT_MARGIN_SECONDS
    result = _request_json(
        "POST",
        base + "/v1/ai-jobs/claim",
        body,
        root=root,
        timeout=timeout,
    )
    if execution is not None:
        # A compatible receipt is necessary even if an old Server returns
        # an authenticated response. Never execute its unbound jobs.
        receipt = result.get('execution') if isinstance(result,dict) else None
        expected = {'file-v1':'file_ready','native-short-v1':'native_short_ready','native-job-v1':'native_job_ready'}.get(execution.get('worker'),'not_ready') if execution.get('profile') is not None else 'not_ready'
        if (not isinstance(receipt,dict) or set(receipt)!={'version','state'}
                or type(receipt['version']) is not int or receipt['version']!=1
                or receipt['state']!=expected or not isinstance(result.get('jobs'),list)
                or len(result['jobs'])>1 or (expected=='not_ready' and result['jobs'])
                or any(not isinstance(job,dict) or not isinstance(job.get('execution'),dict) for job in result['jobs'])):
            raise MgmtSyncError('Server has no compatible account-bound claim receipt')
    return result


def renew_uei_running_job_on_server(*, root=None, request):
    """Existing P-256 signed claim transport with mandatory nonce-bound response MAC."""
    base=resolve_mgmt_base_url(root)
    if not base:raise MgmtSyncError('No management URL for execution renewal')
    response=_request_json('POST',base+'/v1/ai-jobs/claim',
        {'execution':{'version':1,'renewal':request}},root=root,timeout=3.0)
    receipt=response.get('execution')
    if (set(response)!={'execution'} or not isinstance(receipt,dict)
            or set(receipt)!={'version','state','job_id','attempt_id','grant_digest','sequence','ttl_ms'}
            or type(receipt['version']) is not int or receipt['version']!=1
            or any(receipt[k]!=request[k] for k in ('job_id','attempt_id','grant_digest','sequence'))
            or type(receipt['sequence']) is not int or type(receipt['ttl_ms']) is not int
            or receipt['state'] not in ('active','revoked')
            or not (0<receipt['ttl_ms']<=8000 if receipt['state']=='active' else receipt['ttl_ms']==0)):
        raise MgmtSyncError('Execution renewal receipt invalid')
    return receipt


def complete_ai_job_on_server(
    *,
    root: Optional[str] = None,
    job_id: str,
    result: dict,
    claim_token: Optional[str] = None,
    attempt_id: Optional[str] = None,
) -> dict:
    """Complete an AI job for this enrolled Managed Host via management auth."""
    base = resolve_mgmt_base_url(root)
    if not base:
        raise MgmtSyncError(
            "ERROR:\nNo Server management URL is configured for AI job completion.\n\n"
            "No changes were applied."
        )
    body = {"id": str(job_id), "result": dict(result or {})}
    if claim_token is not None:
        body["claim_token"] = str(claim_token)
    if attempt_id is not None:
        body["attempt_id"] = str(attempt_id)
    return _request_json(
        "POST",
        base + "/v1/ai-jobs/complete",
        body,
        root=root,
        timeout=15.0,  # bounded signed completion payload (up to 64 KiB stdout)
    )


# ---------------------------------------------------------------------------
# Server-side identity verification
# ---------------------------------------------------------------------------


def _public_auth_error(internal: str) -> dict:
    text = str(internal or "").lower()
    if "revoked" in text:
        return {
            "error": "management identity revoked",
            "error_class": "REVOKED",
        }
    if "replay" in text:
        return {
            "error": "management request replayed",
            "error_class": "REPLAY_REJECTED",
        }
    if "nonce store full" in text:
        return {
            "error": "management nonce store full; retry later",
            "error_class": "NONCE_STORE_FULL",
        }
    if "unknown" in text or "not enrolled" in text or "does not have a management identity" in text:
        return {
            "error": "management identity not enrolled",
            "error_class": "AUTH_FAILED",
        }
    return {
        "error": "management authentication failed",
        "error_class": "AUTH_FAILED",
    }


def _status_of(client) -> str:
    if not isinstance(client, dict):
        return "unknown"
    status = client.get("mgmt_status")
    if status in ("enrolled", "revoked", "legacy"):
        return status
    if client.get("mgmt_pubkey"):
        return "enrolled"
    return "unknown"


class AllocatorMgmtVerifier:
    """Production verifier: enrolled ECDSA identity in the allocator registry."""

    def __init__(self, allocator):
        self.allocator = allocator

    def _authenticate_locked(self, headers, body, *, op, method, path, nonce_check=None) -> MgmtAuthContext:
        machine_id = MGMT.extract_machine_id(headers)
        if not machine_id:
            raise MgmtAuthError("missing machine id")
        state = self.allocator.load_registry()
        client = (state.get("clients") or {}).get(machine_id)
        error, now, nonce = self.allocator.verify_mgmt_against_client(
            client, machine_id, headers, body, op=op, method=method, path=path,
            **({"nonce_check": nonce_check} if nonce_check is not None else {})
        )
        if error:
            raise MgmtAuthError(error)
        if not isinstance(client, dict):
            raise MgmtAuthError("unknown client identity")
        return MgmtAuthContext(machine_id, client, nonce, int(now or time.time()), allocator=self.allocator)

    def authenticate(self, headers, body, *, op, method, path) -> MgmtAuthContext:
        with self.allocator.registry_lock():
            return self._authenticate_locked(headers, body, op=op, method=method, path=path)

    def admit_ai_job(self, plane, headers, body, *, op, method, path) -> MgmtAuthContext:
        """One admission lock, including durable nonce consumption before any job action.

        Keep the enrolled-key and exact trusted-host checks in the same order.
        Neither job execution nor held-claim waiting may hold this registry lock.
        Other management operations retain their original admission path.
        """
        with self.allocator.ai_nonce_admission() as (check, commit):
            auth = self._authenticate_locked(headers, body, op=op, method=method, path=path,
                                             nonce_check=check)
            # Match the ordinary signed management admission contract:
            # a host unable to authenticate the answer must not claim or
            # complete work, or burn its nonce before that rejection.
            _require_response_key(auth)
            _require_managed_host(plane, auth.machine_id)
            error = commit(auth.machine_id, auth.nonce, auth.now)
            if error:
                raise MgmtAuthError(error)
            return auth

    def commit_nonce(self, machine_id, nonce, now):
        with self.allocator.registry_lock():
            return self.allocator.commit_nonce(machine_id, nonce, now)


class InMemoryMgmtVerifier:
    """Test-only enrolled-identity store. Not a production authentication shortcut."""

    def __init__(self, clock=None):
        self.clients = {}
        self.nonces = {}
        self.clock = clock or (lambda: int(time.time()))

    def enroll(self, machine_id: str, pub_pem: str, mac_key: str = "", hostname: str = ""):
        self.clients[str(machine_id)] = {
            "mgmt_pubkey": pub_pem,
            "mgmt_status": "enrolled",
            "mgmt_mac_key": mac_key,
            "hostname": hostname,
        }

    def revoke(self, machine_id: str):
        client = self.clients.get(str(machine_id))
        if client is None:
            return
        client["mgmt_status"] = "revoked"

    def authenticate(self, headers, body, *, op, method, path) -> MgmtAuthContext:
        machine_id = MGMT.extract_machine_id(headers)
        if not machine_id:
            raise MgmtAuthError("missing machine id")
        client = self.clients.get(machine_id)
        now = int(self.clock())
        status = _status_of(client)
        if client is None or status == "unknown":
            raise MgmtAuthError("unknown client identity")
        if status == "revoked":
            raise MgmtAuthError("management identity revoked")
        if status != "enrolled" or not client.get("mgmt_pubkey"):
            raise MgmtAuthError("this client does not have a management identity")
        error, _ts, nonce = MGMT.verify_signed_mgmt_request(
            client["mgmt_pubkey"],
            machine_id,
            headers,
            body,
            op=op,
            method=method,
            path=path,
            now=now,
        )
        if error:
            raise MgmtAuthError(error)
        key = "%s:%s" % (machine_id, nonce)
        if key in self.nonces:
            raise MgmtAuthError("replayed request")
        return MgmtAuthContext(machine_id, client, nonce, now)

    def commit_nonce(self, machine_id, nonce, now):
        key = "%s:%s" % (machine_id, nonce)
        if key in self.nonces:
            return "replayed request"
        self.nonces[key] = int(now) + 900
        return None


def _authenticate_mgmt_api(verifier, headers, body, *, op, method, path) -> MgmtAuthContext:
    if verifier is None:
        raise MgmtAuthError("management authentication required")
    auth = verifier.authenticate(headers, body, op=op, method=method, path=path)
    # IA-14: a Managed Host without a response key cannot verify any answer, so refuse
    # before the request mutates anything instead of replying unsigned.
    _require_response_key(auth)
    return auth


def _commit_auth_nonce(verifier, auth: MgmtAuthContext) -> None:
    error = verifier.commit_nonce(auth.machine_id, auth.nonce, auth.now)
    if error:
        raise MgmtAuthError(error)


def _require_response_key(auth: MgmtAuthContext) -> str:
    mac = str(auth.client.get("mgmt_mac_key") or "").strip()
    if not mac:
        raise MgmtAuthError("management response authentication is not available")
    return mac


def _with_response_mac(payload: dict, auth: MgmtAuthContext) -> dict:
    mac = _require_response_key(auth)
    out = dict(payload)
    out["request_nonce"] = auth.nonce
    out["response_hmac"] = MGMT.hmac_hex(mac, MGMT.canonical_json(out))
    return out


def _require_managed_host(plane, machine_id: str):
    """Exact enrolled Managed Host lookup. Never creates, never matches hostname."""
    row = plane.conn.execute(
        "SELECT * FROM clients WHERE id = ?", (machine_id,)
    ).fetchone()
    if row is None:
        raise MgmtAuthError("unknown Managed Host")
    trust = str(row["trust_status"] or "")
    if trust and trust != "trusted":
        raise MgmtAuthError("Managed Host is not trusted")
    status = str(row["status"] or "").lower()
    if status in ("retired", "removed", "deleted"):
        raise MgmtAuthError("Managed Host is retired")
    return row


def reviewed_port_record(catalog, name):
    """Return exactly one signed, live port record; never infer an absence from a downgrade."""
    for key in ("publicationVersionCAS","portPublicationEpochCAS","portPublicationSelectorCAS"):
        if type(catalog.get(key)) is not int or catalog[key] != 1:
            raise MgmtSyncError("Server does not support reviewed mixed port publication")
    epoch, web = pending_web_catalog_records(catalog)
    if any(r["name"].casefold()==name.casefold() for r in web):
        raise MgmtSyncError("PUBLICATION_CONFLICT: pending FQDN owns this name")
    rows=catalog.get("ownedRemoteServices")
    if not isinstance(rows,list):
        raise MgmtSyncError("Invalid signed port catalog")
    matches=[r for r in rows if isinstance(r,dict) and str(r.get("name","")).casefold()==name.casefold()]
    if len(matches)>1:
        raise MgmtSyncError("Duplicate signed port publication")
    prior=matches[0] if matches else None
    if prior:
        _parse_expected_publication_version({"id":prior.get("publication_id"),"generation":prior.get("generation")})
        if (not prior.get("publication_id") or not prior.get("destination") or not prior.get("service")
                or prior.get("pending_allocation") or prior.get("delete_pending")
                or type(prior.get("endpoint_port")) is not int or not 1<=prior["endpoint_port"]<=65535
                or type(prior.get("enabled")) is not bool):
            raise MgmtSyncError("Incomplete signed port publication; synchronize before mixed Bundle")
    return epoch,prior


def reviewed_port_version(record):
    return {"id":record["publication_id"],"generation":record["generation"]} if record else {"id":None,"generation":None}


def reviewed_port_definition(record):
    if record is None:
        return None
    return {key:record.get(key) for key in ("destination","service","enabled","public_hostname","endpoint_port",
        "pool_class","target_host","target_port","target_mode","destination_client_id")}


def reviewed_port_upsert(root, name, epoch, version, selector, desired, *, exact=False):
    target=selector["destination"]
    service=selector["service"]
    result=upsert_remote_service_on_server(root=root,name=name,destination=desired["destination"],
        service=desired["service"],enabled=desired["enabled"],public_hostname=desired.get("public_hostname") or "",
        preserve_endpoint_port=desired.get("endpoint_port"),pool_class="fixed-tcp" if service["type"]=="fixed-tcp" else "normal",
        target_host=target["target_host"],target_port=service["port"],target_mode=target["target_mode"],
        destination_client_id=target["destination_client_id"],expected_version=version,expected_epoch=epoch,
        expected_selector=selector,exact_port=exact)
    try:
        receipt=_parse_expected_publication_version({"id":result["publication_id"],"generation":result["publication_generation"]})
        if (receipt["id"] is None or (version["id"] and (receipt["id"]!=version["id"] or receipt["generation"]<version["generation"]))
                or result["server_epoch"]!=epoch or result["name"].casefold()!=name.casefold()
                or result["destination"]!=desired["destination"] or result["service"].casefold()!=desired["service"].casefold()
                or type(result["enabled"]) is not bool or result["enabled"]!=desired["enabled"]
                or result["target_host"]!=target["target_host"] or result["target_port"]!=service["port"]
                or result["target_mode"]!=target["target_mode"] or result.get("destination_client_id")!=target["destination_client_id"]
                or "public_hostname" not in result or result["public_hostname"]!=(desired.get("public_hostname") or None)
                or result.get("pool_class")!=("fixed-tcp" if service["type"]=="fixed-tcp" else "normal")
                or type(result["endpoint_port"]) is not int or not 1<=result["endpoint_port"]<=65535
                or (exact and result["endpoint_port"]!=desired["endpoint_port"])):
            raise ValueError("unexpected port receipt")
    except (KeyError,TypeError,ValueError,ControlPlaneError) as exc:
        raise MgmtAmbiguousWriteError("Reviewed port acknowledgment not verified; review Server state") from exc
    return receipt,result


def reviewed_port_delete(root,name,epoch,version):
    result=delete_remote_service_on_server(root=root,name=name,expected_epoch=epoch,expected_version=version)
    if (result.get("status")!="DELETED" or result.get("server_epoch")!=epoch
            or str(result.get("name","")).casefold()!=name.casefold()
            or result.get("publication_id")!=version["id"] or result.get("publication_generation")!=version["generation"]):
        raise MgmtAmbiguousWriteError("Reviewed port delete acknowledgment not verified; review Server state")
    return reviewed_port_version(None)


def assert_prior_pending_web_selector(plane, row, expected):
    """Fence the reviewed old definition inside the authoritative write transaction.

    Required for reviewed Bundle replacement/deletion, including changes to
    dependencies that do not advance a publication row's version.
    """
    if expected is None:
        return
    validate_pending_web_selector_review(expected)
    if row is None or row["released"] or row["publication_mode"] != "fqdn":
        raise MgmtSyncError("PUBLICATION_CONFLICT: reviewed prior FQDN no longer exists")
    meta = plane.conn.execute(
        "SELECT m.destination_name,o.name AS service_name FROM remote_service_meta m "
        "JOIN service_objects o ON o.id=m.service_object_id WHERE m.service_id=?", (row["id"],)).fetchone()
    if not meta or not meta["destination_name"]:
        raise MgmtSyncError("PUBLICATION_CONFLICT: prior FQDN binding is unavailable")
    from drlink_upgrade_reconcile import resolve_authoritative_remote_target
    target = resolve_authoritative_remote_target(plane, destination=meta["destination_name"],
        owner_client_id=row["client_id"], service_name=meta["service_name"])
    actual = {"service":pending_web_service_review(target["service_object"]),
              "destination":pending_web_destination_review(plane,row["client_id"],
                  meta["destination_name"],resolved=target)}
    if actual != expected:
        raise MgmtSyncError("PUBLICATION_CONFLICT: prior FQDN selector changed after review")


def pending_web_destination_review(plane, owner_id, destination, *, resolved=None):
    """Canonical review of the effective binding and named object identity."""
    from drlink_upgrade_reconcile import resolve_authoritative_destination
    target = resolved if resolved is not None else resolve_authoritative_destination(
        plane, destination=destination, owner_client_id=owner_id)
    obj = plane.get_object(destination)
    return {"object_id": obj["id"] if obj else None,
            "object_generation": int(obj["row_version"]) if obj else None,
            "object_type": obj["type"] if obj else None,
            "target_host": target["target_host"], "target_mode": target["target_mode"],
            "destination_client_id": target.get("destination_client_id")}


def pending_web_service_review(obj, *, catalog=False):
    return {"id":obj["id"], "generation":int(obj["generation"] if catalog else obj["row_version"]),
            "type":obj["type"], "port":int(obj["port"]),
            "application":obj.get("application") if catalog else obj["application"]}


def pending_web_selector_review(catalog, destination, service, *, allow_fixed=False):
    """Select only server-issued review data from the authenticated catalog."""
    if type(catalog.get("pendingWebSelectorCAS")) is not int or catalog["pendingWebSelectorCAS"] != 1:
        raise MgmtSyncError("Server does not support atomic FQDN selector review")
    if not isinstance(destination,str) or not destination.strip() or not isinstance(service,str) or not service.strip():
        raise MgmtSyncError("FQDN selector requires destination and Service Object")
    objects = [r for r in catalog.get("serviceObjects", []) if isinstance(r,dict) and str(r.get("name","")).casefold() == service.strip().casefold()]
    targets = [r for r in catalog.get("pendingWebDestinations", []) if isinstance(r,dict) and str(r.get("name","")).casefold() == destination.strip().casefold()]
    if len(objects) != 1 or len(targets) != 1:
        raise MgmtSyncError("FQDN selector is missing or ambiguous in the reviewed Server catalog")
    try:
        review = {"service":pending_web_service_review(objects[0], catalog=True), "destination":targets[0]["review"]}
    except (KeyError,TypeError,ValueError) as exc:
        raise MgmtSyncError("Invalid FQDN selector catalog record") from exc
    return validate_pending_web_selector_review(review, allow_fixed=allow_fixed)


def validate_pending_web_selector_review(review, *, allow_fixed=False):
    if not isinstance(review,dict) or set(review) != {"service","destination"}:
        raise MgmtSyncError("Invalid FQDN selector review")
    service, dest = review["service"], review["destination"]
    if (not isinstance(service,dict) or set(service) != {"id","generation","type","port","application"}
            or not isinstance(service["id"],str) or not service["id"]
            or type(service["generation"]) is not int or service["generation"] < 1
            or type(service["port"]) is not int or not 1 <= service["port"] <= 65535
            or service["type"] not in (("tcp","fixed-tcp") if allow_fixed else ("tcp",))
            or service["application"] not in (None,"tcp","http","https")
            or not isinstance(dest,dict) or set(dest) != {"object_id","object_generation","object_type",
                 "target_host","target_mode","destination_client_id"}
            or not isinstance(dest["target_host"],str) or not dest["target_host"]
            or dest["target_mode"] not in ("self","routed")
            or (dest["destination_client_id"] is not None and not isinstance(dest["destination_client_id"],str))
            or (dest["object_id"] is None and (dest["object_generation"] is not None or dest["object_type"] is not None))
            or (dest["object_id"] is not None and (not isinstance(dest["object_id"],str) or not dest["object_id"]
                 or type(dest["object_generation"]) is not int or dest["object_generation"] < 1
                 or not isinstance(dest["object_type"],str)))):
        raise MgmtSyncError("Invalid FQDN selector review fields")
    return review


def _pending_web_intent_projection(raw):
    from frp_hostname import WEB_ORIGIN_FIELDS
    intent=json.loads(raw)
    fields=("application","public_scheme","tls_mode","hostname_intent","desired_enabled")
    return {**{k:intent[k] for k in fields},**{k:intent[k] for k in WEB_ORIGIN_FIELDS if k in intent}}


def _server_can_allocate_fqdn(plane) -> bool:
    """True only when the Server config names an explicit publication domain.

    An unreadable or invalid Server config is a definite "cannot allocate": the
    capability is simply not advertised (an explicit False, not a swallowed
    failure). Programming errors such as a missing module still raise.
    """
    from frp_server_config import ConfigError, load_config, publication_domain
    try:
        cfg = load_config(Path(plane.root or "/") / "etc/drlink/config.json")
        return bool(publication_domain(cfg))
    except (OSError, ValueError, ConfigError):
        return False


def build_catalog_payload(plane, *, machine_id: Optional[str] = None) -> dict:
    network_objects = []
    for obj in plane.list_objects():
        if obj["type"] not in ("host", "network", "fqdn", "managed_endpoint"):
            continue
        values = plane._object_values(obj["id"])
        entry = {
            "name": obj["name"],
            "type": obj["type"],
            "values": values,
            "origin": obj.get("origin"),
            "generation": int(obj.get("row_version") or obj.get("generation") or 1),
            "id": obj["id"],
        }
        if obj["type"] == "managed_endpoint":
            cid = obj.get("client_id")
            if not cid:
                link = plane.conn.execute(
                    "SELECT client_id FROM managed_endpoints WHERE object_id = ?",
                    (obj["id"],),
                ).fetchone()
                cid = link["client_id"] if link else None
            if cid:
                entry["client_id"] = cid
            addrs = []
            try:
                addrs = [
                    str(a.get("address") or a)
                    for a in (plane.endpoint_addresses(obj["name"]) or [])
                    if (a.get("address") if isinstance(a, dict) else a)
                ]
            except Exception:
                addrs = []
            if addrs:
                entry["addresses"] = addrs
                if not entry["values"]:
                    entry["values"] = list(addrs)
        network_objects.append(entry)
    service_objects = []
    for sobj in plane.conn.execute(
        "SELECT id, name, type, port, application, row_version FROM service_objects ORDER BY name"
    ):
        generation = 1
        try:
            generation = int(sobj["row_version"] or 1)
        except (KeyError, TypeError, ValueError):
            generation = 1
        service_objects.append(
            {
                "id": sobj["id"],
                "name": sobj["name"],
                "type": sobj["type"],
                "port": int(sobj["port"]),
                "generation": generation,
                "pool_class": "fixed-tcp" if sobj["type"] == "fixed-tcp" else "normal",
                **({"application": sobj["application"]} if sobj["application"] is not None else {}),
            }
        )
    managed_hosts = []
    for row in plane.conn.execute(
        "SELECT id, label, hostname, status, connected, trust_status FROM clients "
        "ORDER BY COALESCE(label, hostname, id)"
    ):
        ep = plane.conn.execute(
            "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id = o.id "
            "WHERE e.client_id = ?",
            (row["id"],),
        ).fetchone()
        addresses = []
        if ep is not None:
            try:
                addresses = [
                    str(a.get("address") or a)
                    for a in (plane.endpoint_addresses(ep["name"]) or [])
                    if (a.get("address") if isinstance(a, dict) else a)
                ]
            except Exception:
                addresses = []
        managed_hosts.append(
            {
                "id": row["id"],
                "name": (ep["name"] if ep else None) or row["label"] or row["hostname"] or row["id"],
                "hostname": row["hostname"],
                "status": row["status"],
                "connected": bool(row["connected"]),
                "trust_status": row["trust_status"],
                "addresses": addresses,
            }
        )
    payload = {
        "networkObjects": network_objects,
        "serviceObjects": service_objects,
        "managedHosts": managed_hosts,
        "syncedAt": utc_now_iso(),
    }
    if machine_id is not None:
        payload["publicationVersionCAS"] = 1
        epoch = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
        if epoch is None:
            raise MgmtSyncError("Server publication epoch unavailable")
        payload["pendingWebPublicationCAS"] = 1
        payload["pendingWebAssignedHostname"] = 1
        payload["pendingWebSelectorCAS"] = 1
        payload["pendingWebPriorSelectorCAS"] = 1
        payload["pendingWebOriginIntent"] = 1
        # FQDN-first for new Web services is advertised only when this Server can
        # actually allocate (an explicit publication domain). Clients never guess.
        if _server_can_allocate_fqdn(plane):
            payload["pendingWebFqdnFirst"] = 1
        # The same resolver used by the write transaction supplies the exact
        # effective binding; clients never infer it from display-only addresses.
        # This helper also serves internal owner-filtered projections for
        # absent hosts. The HTTP handler authenticates the owner separately.
        owner = plane.conn.execute("SELECT label,hostname FROM clients WHERE id=?", (machine_id,)).fetchone()
        aliases = ["this-host","this_host","self",owner["label"],owner["hostname"]] if owner else []
        ep = plane.conn.execute("SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id=o.id WHERE e.client_id=?", (machine_id,)).fetchone()
        if ep:
            aliases.append(ep["name"])
        names = {str(n).strip().casefold():str(n).strip() for n in aliases + [r["name"] for r in network_objects] if n and str(n).strip()} if owner else {}
        destinations = []
        for name in sorted(names.values(), key=str.casefold):
            try:
                review = pending_web_destination_review(plane,machine_id,name)
            except ControlPlaneError as exc:
                _LOG.debug('Unresolved target excluded from reservation catalog: %s',type(exc).__name__)
                continue
            destinations.append({"name":name,"review":review})
        payload["pendingWebDestinations"] = destinations
        payload["portPublicationEpochCAS"] = 1
        payload["portPublicationSelectorCAS"] = 1
        payload["pendingWebPublicationEpoch"] = str(epoch[0])
        payload["ownedPendingWebPublications"] = [
            {"id":row["id"],"name":row["name"],"generation":int(row["row_version"]),
             "public_hostname":row["public_hostname"],"public_port":None,
             "publication_mode":"fqdn","state":"PENDING_INGRESS",
             "destination":row["destination_name"],"service":row["service_name"],
             "server_epoch":str(epoch[0]),
             **_pending_web_intent_projection(row["publication_intent_json"])}
            for row in plane.conn.execute(
                "SELECT p.*,m.destination_name,o.name AS service_name FROM published_services p "
                "LEFT JOIN remote_service_meta m ON m.service_id=p.id "
                "LEFT JOIN service_objects o ON o.id=m.service_object_id "
                "WHERE p.client_id=? AND p.released=0 AND p.publication_mode='fqdn' ORDER BY p.name",
                (machine_id,))
        ]
        # Read-only projection of this authenticated host's existing bindings.
        # Include unresolved rows too, so an Agent cannot guess a replacement
        # for an existing publication with an incomplete reference.
        import frp_server_config as scfg
        try:
            endpoint_host = scfg.resolve_public_endpoint_host(root=getattr(plane, "root", None), fallback="")
        except (ValueError, OSError):
            # Older/minimal Server configuration may not expose a hostname.
            # Keep catalog available; the Agent retains its enrolled endpoint.
            endpoint_host = ""
        payload["ownedRemoteServices"] = [
            {
                "name": row["name"],
                "machine_id": row["client_id"],
                "publication_id": row["id"],
                "generation": int(row["row_version"]),
                "service": row["service_name"],
                "service_object_id": row["service_object_id"],
                "destination": row["destination_name"],
                "destination_client_id": row["destination_client_id"],
                "target_host": row["target_host"],
                "target_port": row["target_port"],
                "target_mode": row["target_mode"],
                "enabled": bool(row["enabled"]),
                "endpoint_host": row["public_hostname"] or endpoint_host,
                "public_hostname": row["public_hostname"] or None,
                "endpoint_port": row["public_port"],
                "pool_class": row["pool_class"],
                "pending_allocation": row["pending_allocation"],
                "delete_pending": row["delete_pending"],
            }
            for row in plane.conn.execute(
                "SELECT p.*, m.service_object_id, m.destination_name, "
                "m.destination_client_id, m.pool_class, m.pending_allocation, "
                "m.delete_pending, o.name AS service_name "
                "FROM published_services p "
                "LEFT JOIN remote_service_meta m ON m.service_id=p.id "
                "LEFT JOIN service_objects o ON o.id=m.service_object_id "
                "WHERE p.client_id=? AND p.released=0 AND p.publication_mode='port' ORDER BY p.name",
                (machine_id,),
            )
        ]
    return payload


def cached_pending_web_publications(plane_db) -> list[dict]:
    """Last observed Server reservations, never Agent runtime definitions."""
    return [json.loads(row["payload"]) for row in plane_db.conn.execute(
        "SELECT payload FROM agent_object_catalog WHERE kind='pending-web-publication' ORDER BY name")]


def pending_web_catalog_records(catalog):
    if type(catalog.get("pendingWebPublicationCAS")) is not int or catalog["pendingWebPublicationCAS"] != 1:
        raise MgmtSyncError("Server does not support pending FQDN publication protocol")
    epoch = catalog.get("pendingWebPublicationEpoch")
    records = catalog.get("ownedPendingWebPublications")
    if not isinstance(epoch,str) or not epoch or not isinstance(records,list):
        raise MgmtSyncError("Invalid pending FQDN catalog")
    from frp_hostname import WEB_ORIGIN_FIELDS, normalize_web_origin_fields
    seen = set()
    for row in records:
        if (not isinstance(row,dict) or not isinstance(row.get("name"),str)
                or not row["name"] or row["name"].casefold() in seen
                or not isinstance(row.get("id"),str) or not row["id"]
                or type(row.get("generation")) is not int or row["generation"] < 1
                or row.get("server_epoch") != epoch or row.get("state") != "PENDING_INGRESS"
                or row.get("publication_mode") != "fqdn" or "public_port" not in row
                or row["public_port"] is not None or type(row.get("desired_enabled")) is not bool
                or not isinstance(row.get("public_hostname"),str) or not row["public_hostname"]
                or row.get("application") not in ("http","https")
                or row.get("public_scheme") not in ("http","https")
                or row.get("hostname_intent") not in ("auto","explicit")
                or "tls_mode" not in row
                or (row["public_scheme"] == "http" and row["tls_mode"] is not None)
                or (row["public_scheme"] == "https" and row["tls_mode"] not in ("server","passthrough"))
                or (row["tls_mode"] == "passthrough" and row["application"] != "https")
                or any(key not in row or (row[key] is not None and not isinstance(row[key],str))
                       for key in ("destination","service"))):
            raise MgmtSyncError("Invalid pending FQDN catalog record")
        origin={k:row[k] for k in WEB_ORIGIN_FIELDS if k in row}
        try:
            if normalize_web_origin_fields(origin,application=row["application"],tls_mode=row["tls_mode"])!=origin:
                raise ValueError("noncanonical origin intent")
        except ValueError as exc:
            raise MgmtSyncError("Invalid pending FQDN origin intent") from exc
        seen.add(row["name"].casefold())
    fields = ("id","name","generation","server_epoch","state","publication_mode",
              "public_port","public_hostname","application","public_scheme","tls_mode",
              "hostname_intent","desired_enabled","destination","service")
    return epoch,[{key:row[key] for key in fields+WEB_ORIGIN_FIELDS if key in row} for row in records]


def _replace_pending_web_projection(plane_db, catalog, now):
    # An old Server or older catalog is not evidence of deletion.
    if "pendingWebPublicationCAS" not in catalog:
        return 0
    _,records = pending_web_catalog_records(catalog)
    with plane_db.batch():
        plane_db.conn.execute("DELETE FROM agent_object_catalog WHERE kind='pending-web-publication'")
        for row in records:
            plane_db.conn.execute(
                "INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
                ("pending-web-publication",row["name"],json.dumps(row,sort_keys=True),now))
    return len(records)


def refresh_pending_web_projection(plane_db, catalog):
    with plane_db.batch():
        _replace_pending_web_projection(plane_db,catalog,utc_now_iso())
    plane_db.commit_if_autonomous()


def apply_catalog_to_agent(plane_db, catalog: dict) -> int:
    """Replace Agent local synchronized catalog from Server payload."""
    now = utc_now_iso()
    with plane_db.batch():
        plane_db.conn.execute("DELETE FROM agent_object_catalog WHERE kind<>'pending-web-publication'")
        count = _replace_pending_web_projection(plane_db,catalog,now)
        for obj in catalog.get("networkObjects") or []:
            if not isinstance(obj, dict) or not obj.get("name"):
                continue
            entry = {
                "name": obj["name"],
                "type": obj.get("type"),
                "values": obj.get("values") or [],
                "origin": obj.get("origin"),
                "generation": obj.get("generation"),
                "id": obj.get("id"),
            }
            if obj.get("client_id"):
                entry["client_id"] = obj.get("client_id")
            if obj.get("addresses"):
                entry["addresses"] = obj.get("addresses")
            payload = json.dumps(entry, sort_keys=True)
            plane_db.conn.execute(
                "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?, ?, ?, ?)",
                ("network-object", obj["name"], payload, now),
            )
            count += 1
        for sobj in catalog.get("serviceObjects") or []:
            if not isinstance(sobj, dict) or not sobj.get("name"):
                continue
            payload = json.dumps(
                {
                    "name": sobj["name"],
                    "type": sobj.get("type"),
                    "port": sobj.get("port"),
                    "generation": sobj.get("generation"),
                    "id": sobj.get("id"),
                    "pool_class": sobj.get("pool_class"),
                    **({"application": sobj["application"]} if "application" in sobj else {}),
                },
                sort_keys=True,
            )
            plane_db.conn.execute(
                "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?, ?, ?, ?)",
                ("service-object", sobj["name"], payload, now),
            )
            count += 1
        for host in catalog.get("managedHosts") or []:
            if not isinstance(host, dict) or not host.get("name"):
                continue
            payload = json.dumps(host, sort_keys=True)
            plane_db.conn.execute(
                "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?, ?, ?, ?)",
                ("managed-host", host["name"], payload, now),
            )
            count += 1
    commit = getattr(plane_db, "commit_if_autonomous", None)
    if callable(commit):
        commit()
    return count


PUBLICATION_RECEIPT_FIELDS = (
    "id", "client_id", "name", "row_version", "public_port", "enabled",
    "service_type", "target_mode", "target_host", "target_port",
)


def _publication_receipt(row):
    return {field: row[field] for field in PUBLICATION_RECEIPT_FIELDS}


def _remote_service_state_current(plane, pub, *, client_id, target_mode, target_host,
                                  target_port, enabled, endpoint_port, status, reason,
                                  pool_class, service_object_id, destination,
                                  destination_client_id, runtime_verified,
                                  public_hostname):
    """Return the stored (status, reason) when the stored publication, meta and
    port claim already equal the desired Remote Service state, so an upsert
    would only churn the revision; otherwise None.

    An *unverified* re-publish (runtime_verified=False, what every explicit
    `system synchronize` sends before it re-applies the runtime) of a publication
    the Server already holds as HEALTHY + runtime_verified is also current: the
    intent is identical, so demoting it to DEGRADED "Runtime activation pending."
    would only record a transient state that the runtime verification then
    reverts without a revision. A runtime failure is still reported by the
    Agent's status push, which does not depend on this write.

    Fail-safe: any missing row or differing field returns None and the normal
    revision-recording path runs.
    """
    try:
        if int(pub["released"] or 0) != 0:
            return None
        if (
            str(pub["service_type"]) != "tcp"
            or str(pub["target_mode"]) != str(target_mode)
            or str(pub["target_host"]) != str(target_host)
            or int(pub["target_port"]) != int(target_port)
            or int(pub["enabled"]) != int(bool(enabled))
            or pub["public_port"] is None
            or int(pub["public_port"]) != int(endpoint_port)
            or str(pub["public_hostname"] or "") != str(public_hostname or "")
        ):
            return None
        meta = plane.conn.execute(
            "SELECT status, pool_class, service_object_id, destination_name, "
            "destination_client_id, pending_allocation, delete_pending, reason, "
            "runtime_verified FROM remote_service_meta WHERE service_id = ?",
            (pub["id"],),
        ).fetchone()
        if meta is None:
            return None
        if (
            str(meta["pool_class"]) != str(pool_class)
            or str(meta["service_object_id"]) != str(service_object_id)
            or str(meta["destination_name"] or "") != str(destination or "")
            or str(meta["destination_client_id"] or "") != str(destination_client_id or "")
            or int(meta["pending_allocation"] or 0) != 0
            or int(meta["delete_pending"] or 0) != 0
        ):
            return None
        stored_status = str(meta["status"])
        stored_reason = str(meta["reason"] or "")
        stored_verified = int(meta["runtime_verified"] or 0)
        exact = (
            stored_reason == str(reason or "")
            and stored_verified == (1 if status == "HEALTHY" and runtime_verified else 0)
        )
        verified_hold = (
            bool(enabled)
            and not runtime_verified
            and stored_status == "HEALTHY"
            and stored_verified == 1
            and stored_reason == ""
        )
        if not ((exact and stored_status == str(status)) or verified_hold):
            return None
        claim = plane.conn.execute(
            "SELECT 1 FROM port_reservations WHERE public_port = ? AND client_id = ? "
            "AND service_id = ? AND released = 0",
            (int(endpoint_port), client_id, pub["id"]),
        ).fetchone()
        if claim is None:
            return None
        return stored_status, stored_reason
    except (KeyError, TypeError, ValueError):
        return None


def _mutate_publication(plane, auth, *args, **kwargs):
    allocator = getattr(auth, "allocator", None)
    guard = getattr(allocator, "remote_service_transaction", None)
    # Remote Service publication advances the authoritative Server revision, so
    # access-policy generation must advance with it or real traffic fails closed
    # with GENERATION_MISMATCH.  Compile that lightweight runtime state before
    # committing this DB transaction instead of taking the slower full activation
    # backup/checkpoint that can exceed the Agent management response timeout.
    kwargs.setdefault("compile_runtime", True)
    kwargs.setdefault("activate_before_commit", True)
    with guard() if callable(guard) else nullcontext():
        return plane._mutate(*args, **kwargs)


def _parse_expected_publication_version(value):
    # Explicit absence differs from an omitted compatibility condition.
    if not isinstance(value, dict) or set(value) != {"id", "generation"}:
        raise MgmtSyncError("INVALID_PUBLICATION_VERSION: expected publication id and generation")
    ident, generation = value["id"], value["generation"]
    if ident is None and generation is None:
        return value
    if not isinstance(ident, str) or not ident or type(generation) is not int or generation < 1:
        raise MgmtSyncError("INVALID_PUBLICATION_VERSION: invalid publication identity or generation")
    return value


def _check_expected_publication_version(expected, pub):
    if expected is None:
        return  # old Agent wire compatibility
    actual = {"id": pub["id"], "generation": int(pub["row_version"])} if pub is not None else {"id": None, "generation": None}
    if expected != actual:
        raise MgmtSyncError(
            "PUBLICATION_CONFLICT: Remote Service changed since the Agent observed it. "
            "Review the current Server publication before retrying. No changes were applied."
        )


def _validate_managed_publication(plane, client_id, name, operation, context, *, target=None, enabled=None,
                                  public_hostname=None, public_hostname_present=False):
    """Fence a managed request at the Server write boundary, before allocator effects.

    A normal Agent-local operation has no context and retains its existing contract.
    Managed requests must match current epoch, ownership, operation, reviewed definition
    and relevant object versions. Once the first publication commits, only its same
    desired state can be verified again; a later cancel cannot pretend it never ran.
    """
    if context is None:
        return None
    if (not isinstance(context, dict) or set(context) != {"id", "epoch"}
            or not isinstance(context["id"], str) or not isinstance(context["epoch"], str)):
        raise MgmtSyncError("Invalid managed Remote Service request context.")
    epoch = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    if epoch is None or epoch[0] != context["epoch"]:
        raise MgmtSyncError("Managed Remote Service request belongs to an old Server epoch.")
    row = plane.conn.execute(
        "SELECT * FROM managed_remote_service_requests WHERE id=? AND client_id=? AND name=? COLLATE NOCASE",
        (context["id"], client_id, name)).fetchone()
    if (row is None or row["status"] != "PENDING" or row["operation"] != operation
            or row["delivered_at"] is None):
        raise MgmtSyncError("Managed Remote Service request is no longer pending for this operation.")
    if row["cancel_requested_at"] and not row["effect_applied_at"]:
        raise MgmtSyncError("Managed Remote Service request was cancelled before publication.")
    current = v24._managed_remote_service_definition(plane, client_id, name)
    if row["effect_applied_at"]:
        if not v24._managed_request_publication_valid(plane, client_id, row):
            raise MgmtSyncError("Managed Remote Service publication changed after the request was applied.")
    elif current != json.loads(row["expected_json"]):
        raise MgmtSyncError("Managed Remote Service changed after the request was reviewed.")
    if operation == "set":
        desired = json.loads(row["desired_json"])
        if "public_hostname" in desired:
            if not public_hostname_present:
                raise MgmtSyncError("Managed Remote Service hostname is missing from the Agent publication.")
            from frp_hostname import preserve_stored_public_hostname
            request_hostname = preserve_stored_public_hostname(public_hostname)
            if request_hostname != desired["public_hostname"]:
                raise MgmtSyncError("Managed Remote Service hostname differs from the reviewed request.")
        try:
            from drlink_upgrade_reconcile import resolve_authoritative_remote_target
            refs = v24.managed_request_reference_versions(plane, client_id, desired)
            want = resolve_authoritative_remote_target(plane, destination=desired["destination"],
                owner_client_id=client_id, service_name=desired["service"])
        except ControlPlaneError as exc:
            raise MgmtSyncError("Managed Remote Service request dependency no longer resolves.") from exc
        if row["ref_versions"] is not None:
            try:
                from drlink_references import revalidate_at_use
                kinds = {"service": "service_object", "client": "managed_host",
                         "object": "network_object"}
                stored = json.loads(row["ref_versions"])
                if not isinstance(stored, dict) or set(stored) != set(refs):
                    raise ValueError("reference key set changed")
                for key, current in refs.items():
                    value = stored[key]
                    if (not isinstance(value, dict) or set(value) != {"id", "version"}
                            or not isinstance(value["id"], str) or not value["id"]
                            or isinstance(value["version"], bool)
                            or not isinstance(value["version"], int) or value["version"] < 1
                            or value != current):
                        raise ValueError("reference identity or version changed")
                snapshot = [
                    {"kind": kinds[key], "id": value["id"],
                     "row_version": value["version"]}
                    for key, value in stored.items()
                ]
                revalidate_at_use(plane.conn, snapshot)
            except (ControlPlaneError, KeyError, TypeError, ValueError) as exc:
                raise MgmtSyncError(
                    "Managed Remote Service request dependency changed after review.") from exc
        if (desired["enabled"] != enabled or target["service_object"]["id"] != want["service_object"]["id"]
                or any(target.get(k) != want.get(k) for k in
                       ("target_mode", "target_host", "target_port", "destination_client_id"))):
            raise MgmtSyncError("Managed Remote Service publication does not match the reviewed request.")
    return row["id"]


def _pending_web_wire_version(body, *, required, optional=()):
    if not isinstance(body, dict) or set(body)-set(required)-set(optional)-{"protocol_version","expected_publication_version","expected_server_epoch"}:
        raise MgmtSyncError("Unsupported pending web publication fields")
    if type(body.get("protocol_version")) is not int or body["protocol_version"] != 1:
        raise MgmtSyncError("Unsupported pending web publication protocol version")
    if not set(required).issubset(body):
        raise MgmtSyncError("Required pending web publication fields missing")
    if not isinstance(body.get("expected_server_epoch"),str) or not body["expected_server_epoch"]:
        raise MgmtSyncError("Expected Server epoch is required")
    return _parse_expected_publication_version(body.get("expected_publication_version"))


def _check_pending_web_epoch(plane, expected):
    epoch = plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
    if epoch is None or expected != epoch[0]:
        raise MgmtSyncError("PUBLICATION_CONFLICT: Server epoch changed; review current publication")


def _assert_pending_web_registry_clear(auth, name):
    # Called under the existing allocator's registry -> SQLite lock order.
    # Standalone management fixtures have no allocator, and cannot expose ports.
    allocator = auth.allocator
    if allocator is None:
        return
    from drlink_v24_runtime import remote_service_proxy_id
    state = allocator.load_registry()
    client = state.get("clients", {}).get(auth.machine_id, {})
    services = client.get("services", {})
    aliases = {name.casefold(), remote_service_proxy_id(name).casefold()}
    for sid, rec in services.items():
        if str(sid).casefold() in aliases or str(rec.get("name") or "").casefold() in aliases:
            raise MgmtSyncError("Pending FQDN conflicts with existing registry service")


def _pending_web_origin_contract(body):
    if "origin_contract" not in body and "origin_fields" not in body:
        return False
    if type(body.get("origin_contract")) is not int or body["origin_contract"] != 1:
        raise MgmtSyncError("Invalid web origin intent capability")
    if "origin_fields" in body and not isinstance(body["origin_fields"],dict):
        raise MgmtSyncError("Invalid web origin fields")
    return True


def server_reserve_pending_web(plane, auth, body):
    from drlink_v24 import validate_public_name
    required = ("name","destination","service","enabled")
    optional = ("application","hostname","public_scheme","tls_mode","assigned_hostname")
    expected = _pending_web_wire_version(body, required=required, optional=optional+("expected_selector","expected_prior_selector","origin_fields","origin_contract"))
    origin_contract = _pending_web_origin_contract(body)
    prior_selector = validate_pending_web_selector_review(body["expected_prior_selector"]) if "expected_prior_selector" in body else None
    selector = validate_pending_web_selector_review(body["expected_selector"]) if "expected_selector" in body else None
    if any(not isinstance(body[key], str) or not body[key].strip()
           for key in ("name","destination","service")) or type(body["enabled"]) is not bool:
        raise MgmtSyncError("Invalid pending web publication definition")
    if any(key in body and not isinstance(body[key],str) for key in optional):
        raise MgmtSyncError("Invalid pending web publication field type")
    _require_managed_host(plane,auth.machine_id)
    name = validate_public_name(body["name"],"Remote Service name")
    guard = getattr(auth.allocator,"remote_service_transaction",None)
    with guard() if callable(guard) else nullcontext():
        _assert_pending_web_registry_clear(auth,name)
        return plane.reserve_pending_web_publication(auth.machine_id,name,
            destination=body["destination"],service=body["service"],enabled=body["enabled"],
            expected_version=expected,expected_epoch=body["expected_server_epoch"], expected_selector=selector,
            expected_prior_selector=prior_selector, origin_fields=body.get("origin_fields"),
            origin_contract=origin_contract,
            **{key:body[key] for key in optional if key in body})


def server_cancel_pending_web(plane,auth,name,body):
    from drlink_v24 import validate_public_name
    expected = _pending_web_wire_version(body, required=(), optional=("expected_prior_selector","origin_contract"))
    origin_contract = _pending_web_origin_contract(body)
    prior_selector = validate_pending_web_selector_review(body["expected_prior_selector"]) if "expected_prior_selector" in body else None
    name = validate_public_name(name,"Remote Service name")
    _require_managed_host(plane,auth.machine_id)
    guard = getattr(auth.allocator,"remote_service_transaction",None)
    with guard() if callable(guard) else nullcontext():
        _assert_pending_web_registry_clear(auth,name)
        return plane.cancel_pending_web_publication(auth.machine_id,name,expected_version=expected,
                                                    expected_epoch=body["expected_server_epoch"],
                                                    expected_prior_selector=prior_selector,origin_contract=origin_contract)


def conflicting_remote_service_binding(plane, *, owner_id, name, destination, service,
                                       service_object_id, target, preserve_existing=False):
    """Compare effective bindings under the caller's publication transaction."""
    candidates = plane.conn.execute(
        "SELECT s.name, m.destination_name, m.destination_client_id "
        "FROM published_services s "
        "JOIN remote_service_meta m ON m.service_id=s.id "
        "WHERE s.client_id=? AND s.released=0 AND m.delete_pending=0 "
        "AND m.service_object_id=?",
        (owner_id, service_object_id),
    ).fetchall()
    from drlink_upgrade_reconcile import _normalize_target_host, resolve_authoritative_remote_target

    def binding_key(target):
        bound = target.get('destination_client_id')
        host = _normalize_target_host(target['target_host'])
        if bound:
            return ('client', str(bound))
        if host == '127.0.0.1':
            return ('client', str(owner_id))
        return ('address', target['target_mode'], host)

    wanted_binding = binding_key(target)
    bindings = []
    for candidate in candidates:
        bound = candidate["destination_client_id"] or None
        if bound:
            if wanted_binding == ('client', str(bound)):
                bindings.append(candidate)
            continue
        prior_destination = str(candidate["destination_name"] or "")
        if prior_destination.casefold() == destination.casefold():
            bindings.append(candidate)
            continue
        try:
            prior_target = resolve_authoritative_remote_target(
                plane, destination=prior_destination,
                owner_client_id=owner_id, service_name=service,
            )
        except ControlPlaneError as exc:
            # An invalid old dependency has no effective address. Do not
            # infer one from stale runtime fields or mutate that publication.
            _LOG.debug('Prior publication dependency unavailable: %s',type(exc).__name__)
            continue
        if binding_key(prior_target) == wanted_binding:
            bindings.append(candidate)
    if preserve_existing and any(str(row["name"]).casefold() == name.casefold() for row in bindings):
        return None
    duplicate = next((row["name"] for row in bindings if row["name"].casefold() != name.casefold()), None)
    if duplicate:
        return duplicate
    for row in plane.conn.execute(
            "SELECT name, desired_json FROM managed_remote_service_requests WHERE client_id=? "
            "AND status='PENDING' AND operation='set' AND name<>? COLLATE NOCASE", (owner_id,name)):
        desired = json.loads(row["desired_json"])
        if str(desired.get("service") or "").casefold() != service.casefold():
            continue
        other = str(desired.get("destination") or "")
        if other.casefold() == destination.casefold():
            return row["name"]
        try:
            prior_target = resolve_authoritative_remote_target(plane,destination=other,
                owner_client_id=owner_id,service_name=service)
        except ControlPlaneError as exc:
            _LOG.debug('Pending publication dependency unavailable: %s',type(exc).__name__)
            continue
        if binding_key(prior_target) == wanted_binding:
            return row["name"]
    return None


def server_upsert_remote_service(plane, auth: MgmtAuthContext, body: dict) -> dict:
    machine_id = auth.machine_id
    if set(body) & {"application", "publication", "publication_mode", "hostname_intent",
                    "hostnameIntent", "hostname", "public_scheme", "publicScheme", "tls_mode",
                    "tlsMode", "origin_host", "originHost", "origin_tls_name", "originTlsName",
                    "origin_trust", "originTrustRef", "origin_trust_ref"}:
        raise MgmtSyncError("Explicit web publication fields not supported by the legacy Agent protocol")
    name = str(body.get("name") or "").strip()
    destination = str(body.get("destination") or "").strip()
    destination_client_id = str(body.get("destination_client_id") or "").strip() or None
    service = str(body.get("service") or "").strip()
    enabled = bool(body.get("enabled", True))
    pool_class = str(body.get("pool_class") or "normal").strip().lower()
    preserve = body.get("preserve_endpoint_port")
    runtime_verified = bool(body.get("runtime_verified", False))
    expected_version = (_parse_expected_publication_version(body["expected_publication_version"])
                        if "expected_publication_version" in body else None)
    expected_epoch = body.get("expected_server_epoch")
    strict_port = body.get("require_exact_endpoint_port", False)
    expected_selector = (validate_pending_web_selector_review(body["expected_selector"], allow_fixed=True)
                         if "expected_selector" in body else None)
    if expected_selector is not None and (expected_epoch is None or expected_version is None):
        raise MgmtSyncError("Port selector review requires epoch and publication version")
    if "expected_server_epoch" in body and (not isinstance(expected_epoch, str) or not expected_epoch or expected_version is None):
        raise MgmtSyncError("Port publication epoch requires an explicit reviewed version")
    if type(strict_port) is not bool or (strict_port and (
            expected_epoch is None or type(preserve) is not int or not 1 <= preserve <= 65535)):
        raise MgmtSyncError("Exact endpoint restoration requires reviewed epoch/version and valid port")
    if not name or not destination or not service:
        raise MgmtSyncError("Remote Service name, destination, and service are required")

    client = _require_managed_host(plane, machine_id)
    host_label = client["label"] or client["hostname"] or machine_id

    existing = plane.conn.execute(
        "SELECT s.id, s.public_port, s.publication_mode, m.pool_class, m.status, m.destination_client_id FROM published_services s "
        "LEFT JOIN remote_service_meta m ON m.service_id = s.id "
        "WHERE s.client_id = ? AND s.name = ? COLLATE NOCASE AND s.released = 0",
        (client["id"], name),
    ).fetchone()
    if existing is not None and existing["publication_mode"] == "fqdn":
        raise MgmtSyncError("Pending FQDN publication requires the web publication protocol")
    agent_supplied_client_id = destination_client_id
    prior_client_id = None
    if existing is not None:
        prior = existing["destination_client_id"] if "destination_client_id" in existing.keys() else None
        if prior:
            prior_client_id = str(prior)

    from drlink_upgrade_reconcile import resolve_authoritative_remote_target

    try:
        # Rename continuity may use prior_client_id only: that value is
        # Server-owned evidence for an existing Remote Service. Agent-supplied
        # destination_client_id alone never establishes a new unresolved bind.
        authoritative = resolve_authoritative_remote_target(
            plane,
            destination=destination,
            owner_client_id=client["id"],
            service_name=service,
            destination_client_id=agent_supplied_client_id,
            server_bound_client_id=prior_client_id,
        )
    except ControlPlaneError as first_exc:
        raise MgmtSyncError(str(first_exc)) from first_exc

    sobj = authoritative["service_object"]
    target_host = str(authoritative["target_host"])
    target_port = int(authoritative["target_port"])
    target_mode = str(authoritative["target_mode"])
    destination_client_id = authoritative.get("destination_client_id")
    expected_pool = "fixed-tcp" if sobj["type"] == "fixed-tcp" else "normal"
    if pool_class not in ("normal", "fixed-tcp"):
        pool_class = expected_pool
    if pool_class != expected_pool:
        raise MgmtSyncError("pool_class does not match Service Object type")

    if existing and existing["pool_class"] and existing["pool_class"] != pool_class:
        raise MgmtSyncError(
            "The Service type cannot be changed between standard TCP and Fixed TCP "
            "for an existing Remote Service. Delete and recreate the Remote Service."
        )

    endpoint_port = proxy_id = publication = None
    desired_hostname = None
    status = reason = ""

    def write():
        nonlocal endpoint_port, proxy_id, publication, status, reason, desired_hostname
        from frp_frontend import assert_port_legacy_name_not_retired
        assert_port_legacy_name_not_retired(plane,client["id"],name)
        if expected_epoch is not None:
            _check_pending_web_epoch(plane, expected_epoch)
        if expected_version is not None:
            current = plane.conn.execute(
                "SELECT id,row_version FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE AND released=0",
                (client["id"], name),
            ).fetchone()
            _check_expected_publication_version(expected_version, current)
        # The initial dependency lookup happens before BEGIN IMMEDIATE. A public
        # Server deletion/edit can commit before this Agent publication acquires
        # the write lock. Re-resolve under the same transaction as the insert,
        # otherwise a deleted Service Object may still obtain a live endpoint.
        try:
            latest_target = resolve_authoritative_remote_target(
                plane,
                destination=destination,
                owner_client_id=client["id"],
                service_name=service,
                destination_client_id=agent_supplied_client_id,
                server_bound_client_id=prior_client_id,
            )
        except ControlPlaneError as exc:
            raise MgmtSyncError(
                "Remote Service dependency changed during publication. "
                "Synchronize the catalog and retry. No changes were applied."
            ) from exc
        managed_id = _validate_managed_publication(plane, client["id"], name, "set",
            body.get("managed_request"), target=latest_target, enabled=enabled,
            public_hostname=body.get("public_hostname"),
            public_hostname_present="public_hostname" in body)
        latest_object = latest_target["service_object"]
        if expected_selector is not None:
            actual_selector = {"service":pending_web_service_review(latest_object),
                "destination":pending_web_destination_review(plane,client["id"],destination,resolved=latest_target)}
            if actual_selector != expected_selector:
                raise MgmtSyncError("PUBLICATION_CONFLICT: port selector changed after review")
        if (
            str(latest_object["id"]) != str(sobj["id"])
            or str(latest_object["type"]) != str(sobj["type"])
            or int(latest_object["port"]) != int(sobj["port"])
            or str(latest_target["target_host"]) != target_host
            or int(latest_target["target_port"]) != target_port
            or str(latest_target["target_mode"]) != target_mode
            or latest_target.get("destination_client_id") != destination_client_id
        ):
            raise MgmtSyncError(
                "Remote Service dependency changed during publication. "
                "Synchronize the catalog and retry. No changes were applied."
            )
        # Check the effective binding under the publication write lock, before
        # allocator calls. Managed Host aliases share its immutable ID; IP/FQDN
        # objects share the normalized authoritative address, not their labels.
        # Keep unchanged legacy publications operable; reject new duplicates
        # and rebindings without deleting existing user assets.
        duplicate = conflicting_remote_service_binding(plane, owner_id=client["id"], name=name,
            destination=destination, service=service, service_object_id=sobj["id"],
            target=latest_target, preserve_existing=True)
        if duplicate:
            raise MgmtSyncError("Destination and Service binding already uses Remote Service %s. No changes were applied." % duplicate)
        # Serialize publication and local allocator bookkeeping together. No
        # Agent network I/O runs while this Server write transaction is held.
        existing = plane.conn.execute(
            "SELECT s.id, s.public_port, s.public_hostname, s.publication_mode FROM published_services s "
            "WHERE s.client_id=? AND s.name=? COLLATE NOCASE AND s.released=0",
            (client["id"], name),
        ).fetchone()
        if existing is not None and existing["publication_mode"] == "fqdn":
            raise MgmtSyncError("Pending FQDN publication requires the web publication protocol")
        from frp_hostname import normalize_public_hostname_change
        hostname_input = (
            body.get("public_hostname") if "public_hostname" in body
            else (existing["public_hostname"] if existing is not None else None)
        )
        try:
            desired_hostname = normalize_public_hostname_change(
                existing["public_hostname"] if existing is not None else None,
                hostname_input,
            )
        except ValueError as exc:
            raise MgmtSyncError(str(exc)) from exc
        endpoint_port = None
        proxy_id = None
        # The Server reservation is authoritative. An Agent's cached port hint
        # may be stale after reconnect; it must never move an existing endpoint.
        if existing is not None and existing["public_port"] is not None:
            endpoint_port = int(existing["public_port"])
        elif preserve is not None:
            endpoint_port = int(preserve)
        if strict_port and endpoint_port != preserve:
            raise MgmtSyncError("PUBLICATION_CONFLICT: existing endpoint differs from exact restore port")
        # An ordinary Agent synchronization may refresh or disable the old
        # endpoint, but must never allocate a different Port mid-migration.
        from frp_frontend import _port_web_migrations
        try:
            retained = _port_web_migrations(plane).get(existing["id"]) if existing is not None else None
            retained_port = retained["review"]["source"]["port"] if retained else None
            if retained and enabled:
                from frp_frontend import _port_web_execution
                if _port_web_execution(plane,existing["id"]) is not None:
                    raise MgmtSyncError("Port retirement is active; ordinary enable or re-publication denied")
            if retained and endpoint_port != retained_port:
                raise MgmtSyncError("Port migration is retained; original reservation changed")
        except (ValueError, TypeError, KeyError) as exc:
            raise MgmtSyncError("Port migration inventory is invalid") from exc

        allocator = getattr(auth, "allocator", None)
        if allocator is not None:
            # Authoritative FRP registry allocation (single allocator authority).
            # Exclude only this existing publication's *own* Server reservation.
            # Its FRP registry proxy may be missing during reconnect/re-render:
            # treating its held port as a different owner's collision silently
            # reallocates the public endpoint on enable/reconcile (F002).
            # Every other reservation/publication remains protected, including
            # ambiguous/legacy reservations without matching owner IDs.
            own_id = existing["id"] if existing is not None else None
            extra_used = {
                r["public_port"]
                for r in plane.conn.execute(
                    "SELECT public_port, client_id, service_id FROM port_reservations "
                    "WHERE released = 0 AND public_port IS NOT NULL"
                )
                if own_id is None or not (
                    r["client_id"] == client["id"] and r["service_id"] == own_id
                )
            }
            extra_used |= {
                r["public_port"]
                for r in plane.conn.execute(
                    "SELECT id, public_port FROM published_services "
                    "WHERE public_port IS NOT NULL AND released = 0"
                )
                if own_id is None or r["id"] != own_id
            }
            try:
                reserved = allocator.reserve_remote_service_endpoint(
                    machine_id,
                    name,
                    pool_class,
                    local_ip=target_host,
                    local_port=target_port,
                    preserve_port=endpoint_port,
                    extra_used=extra_used,
                    enabled=enabled,
                    **({"require_exact_port": True} if strict_port or retained is not None else {}),
                )
            except Exception as exc:
                raise MgmtSyncError("Endpoint allocation failed: %s" % exc) from exc
            endpoint_port = int(reserved["remote_port"])
            proxy_id = reserved.get("proxy_id")
        elif endpoint_port is None:
            # Test/local path without a live Allocator instance. Keep its port
            # reservation inside this outer publication transaction so a later
            # activation failure can roll back the complete mutation.
            with plane.batch():
                endpoint_port = v24.allocate_endpoint_port(
                    plane, client["id"], name, pool_class
                )

        if strict_port and endpoint_port != preserve:
            raise MgmtSyncError("PUBLICATION_CONFLICT: exact endpoint restoration not acknowledged")
        if retained is not None and endpoint_port != retained_port:
            raise MgmtSyncError("Port migration is retained; exact endpoint allocation not acknowledged")
        if enabled and runtime_verified and endpoint_port is not None:
            try:
                from drlink_upgrade_reconcile import server_destination_reason

                dest_reason = server_destination_reason(
                    plane,
                    destination,
                    owner_client_id=client["id"],
                    destination_client_id=destination_client_id,
                )
            except Exception:
                dest_reason = None
            if dest_reason:
                status = "DEGRADED"
                reason = dest_reason
            else:
                status = "HEALTHY"
                reason = ""
        elif not enabled:
            status = "DISABLED"
            reason = ""
        else:
            status = "DEGRADED"
            reason = "Runtime activation pending."

        if endpoint_port is not None:
            other = plane.conn.execute(
                "SELECT id FROM published_services WHERE public_port=? AND released=0 "
                "AND NOT (client_id=? AND name=? COLLATE NOCASE)",
                (endpoint_port, client["id"], name),
            ).fetchone()
            reservation = plane.conn.execute(
                "SELECT client_id,service_id,service_name FROM port_reservations WHERE public_port=? AND released=0",
                (endpoint_port,),
            ).fetchone()
            own_pending = (reservation and not reservation["service_id"] and
                           reservation["client_id"] == client["id"] and
                           str(reservation["service_name"]).lower() == name.lower())
            if other or (reservation and not own_pending and (existing is None or
                    reservation["client_id"] != client["id"] or
                    reservation["service_id"] != existing["id"])):
                raise MgmtSyncError("Remote Service endpoint is reserved by another publication")
        # An explicit `system synchronize` re-POSTs every Remote Service with the
        # Agent's current desired state. When Server state already equals it,
        # recording another revision (+ snapshot + audit + policy recompile) is
        # pure churn. Detect that under the write lock, before any mutation.
        if endpoint_port is not None:
            current_pub = plane.conn.execute(
                "SELECT * FROM published_services WHERE client_id = ? AND name = ?",
                (client["id"], name),
            ).fetchone()
            stored_state = None if current_pub is None else _remote_service_state_current(
                plane, current_pub, client_id=client["id"],
                target_mode=target_mode, target_host=target_host,
                target_port=target_port, enabled=enabled,
                endpoint_port=endpoint_port, status=status, reason=reason,
                pool_class=pool_class, service_object_id=sobj["id"],
                destination=destination,
                destination_client_id=destination_client_id,
                runtime_verified=runtime_verified,
                public_hostname=desired_hostname,
            )
            if stored_state is not None:
                status, reason = stored_state
                publication = _publication_receipt(current_pub)
                raise NoOpMutation("Remote Service %s already current" % name)
        prior_publication = plane.conn.execute(
            "SELECT p.id,p.row_version,m.service_object_id,m.destination_name,m.destination_client_id,m.pool_class "
            "FROM published_services p LEFT JOIN remote_service_meta m ON m.service_id=p.id "
            "WHERE p.client_id=? AND p.name=? COLLATE NOCASE AND p.released=0", (client["id"],name)).fetchone()
        with plane.batch():
            plane.set_published_service(
                client["id"],
                name,
                service_type="tcp",
                target_mode=target_mode,
                target_host=target_host,
                target_port=target_port,
                enabled=enabled,
                public_port=endpoint_port,
                public_hostname=(desired_hostname or "") if "public_hostname" in body else None,
            )
            pub = plane.conn.execute(
                "SELECT * FROM published_services WHERE client_id = ? AND name = ?",
                (client["id"], name),
            ).fetchone()
            if (prior_publication is not None and pub["row_version"] == prior_publication["row_version"]
                    and (prior_publication["service_object_id"],prior_publication["destination_name"],
                         prior_publication["destination_client_id"],prior_publication["pool_class"]) !=
                        (sobj["id"],destination,destination_client_id,pool_class)):
                plane.conn.execute("UPDATE published_services SET row_version=row_version+1,updated_at=? WHERE id=?",
                                   (utc_now_iso(),pub["id"]))
                pub = plane.conn.execute("SELECT * FROM published_services WHERE id=?", (pub["id"],)).fetchone()
            publication = _publication_receipt(pub)
            plane.conn.execute(
                "INSERT OR REPLACE INTO remote_service_meta"
                "(service_id, status, pool_class, service_object_id, destination_name, "
                "destination_client_id, pending_allocation, delete_pending, reason, runtime_verified) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?)",
                (
                    pub["id"],
                    status,
                    pool_class,
                    sobj["id"],
                    destination,
                    destination_client_id,
                    reason,
                    1 if status == "HEALTHY" and runtime_verified else 0,
                ),
            )
            if endpoint_port is not None:
                plane.conn.execute(
                    "INSERT OR REPLACE INTO port_reservations"
                    "(public_port, client_id, service_id, service_name, released, created_at) "
                    "VALUES (?, ?, ?, ?, 0, ?)",
                    (endpoint_port, client["id"], pub["id"], name, utc_now_iso()),
                )
            if managed_id is not None:
                record_managed_request_effect(plane.conn, managed_id)
            return {
                "entity": {"type": "remote-service", "id": name, "name": name},
                "operation": "set",
                "after": "agent %s remote-service %s" % (machine_id, name),
            }

    try:
        _mutate_publication(plane, auth,
            "mgmt set remote-service %s [agent %s]" % (name, machine_id),
            "mgmt set remote service",
            write,
        )
    except NoOpMutation:
        pass  # unchanged: `publication`, status, endpoint_port already bound by write()
    endpoint_host = "127.0.0.1"
    try:
        import frp_server_config as scfg

        endpoint_host = (
            scfg.resolve_public_endpoint_host(root=getattr(plane, "root", None), fallback="")
            or endpoint_host
        )
    except Exception:
        endpoint_host = os.environ.get("DRLINK_HOST") or endpoint_host
    # A hostname belongs to this Remote Service, unlike the shared Server
    # access alias. Returning it as the endpoint host lets the Agent persist
    # and display the assigned origin while preserving the same FRP port and
    # end-to-end TLS stream. Legacy publications retain the shared host.
    assigned_hostname = desired_hostname
    if assigned_hostname:
        endpoint_host = assigned_hostname
    return {
        "name": name,
        "destination": destination,
        "destination_client_id": destination_client_id,
        "service": service,
        "enabled": enabled,
        "status": status,
        "endpoint_host": endpoint_host,
        "public_hostname": assigned_hostname,
        "endpoint_port": endpoint_port,
        "pool_class": pool_class,
        "pending_allocation": 0 if endpoint_port is not None else 1,
        "reason": reason,
        "managed_host": host_label,
        "machine_id": machine_id,
        "proxy_id": proxy_id,
        "publication": publication,
        "generation": 1,  # legacy wire field; explicit publication version below
        "publication_id": publication["id"],
        "publication_generation": int(publication["row_version"]),
        **({"server_epoch":expected_epoch} if expected_epoch is not None else {}),
        "runtime_verified": runtime_verified,
        "target_host": target_host,
        "target_port": target_port,
        "target_mode": target_mode,
    }


def server_delete_remote_service(plane, auth: MgmtAuthContext, name: str,
                                 expected_publication: Optional[dict] = None,
                                 expected_version: Optional[dict] = None,
                                 managed_request: Optional[dict] = None,
                                 expected_epoch: Optional[str] = None) -> dict:
    machine_id = auth.machine_id
    client = _require_managed_host(plane, machine_id)
    if expected_epoch is not None and (not isinstance(expected_epoch, str) or not expected_epoch or expected_version is None):
        raise MgmtSyncError("Port publication epoch requires an explicit reviewed version")
    if expected_publication is not None and (
            not isinstance(expected_publication, dict) or
            set(expected_publication) != set(PUBLICATION_RECEIPT_FIELDS)):
        raise MgmtSyncError("Invalid publication cleanup receipt")

    class PublicationChanged(ControlPlaneError):
        pass

    outcome = {"status": "ABSENT", "name": name}
    def write():
        if expected_epoch is not None:
            _check_pending_web_epoch(plane, expected_epoch)
        managed_id = _validate_managed_publication(plane, client["id"], name, "delete", managed_request)
        # Compare under the same write lock used by upsert/allocator changes.
        pub = plane.conn.execute(
            "SELECT * FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE AND released=0",
            (client["id"], name),
        ).fetchone()
        # Epoch-bound operations must not mistake another operator's deletion
        # for their own acknowledged mutation. Legacy idempotency is retained.
        if expected_epoch is not None:
            _check_expected_publication_version(expected_version, pub)
        # An already absent service is an idempotent delete. An existing
        # replacement must never be deleted with a stale offline receipt.
        if pub is None:
            raise PublicationChanged()
        if pub["publication_mode"] == "fqdn":
            raise MgmtSyncError("Pending FQDN publication requires explicit web lifecycle handling")
        _check_expected_publication_version(expected_version, pub)
        if expected_publication is not None and _publication_receipt(pub) != expected_publication:
            outcome["status"] = "SUPERSEDED"
            raise PublicationChanged()
        from frp_frontend import assert_port_web_migration_release_unfenced
        assert_port_web_migration_release_unfenced(plane,owner_id=client["id"],publication_id=pub["id"])
        allocator = getattr(auth, "allocator", None)
        if allocator is not None:
            try:
                released = allocator.release_remote_service_endpoint(machine_id, name)
            except Exception as exc:
                raise MgmtSyncError(
                    "Remote Service endpoint release was not confirmed by the Server allocator. "
                    "Server publication was not deleted. Inspect diagnostics before retrying."
                ) from exc
            expected_port = int(pub["public_port"]) if pub["public_port"] is not None else None
            returned_port = released.get("released_port") if isinstance(released, dict) else None
            try:
                returned_port = int(returned_port) if returned_port is not None else None
            except (TypeError, ValueError) as exc:
                raise MgmtSyncError("Server allocator returned an invalid released port.") from exc
            # A stale disabled upsert can revive only SQLite bookkeeping;
            # it did not reserve a registry proxy. Ordinary delete stays strict.
            absent_disabled_cleanup = (expected_publication is not None and
                                       not pub["enabled"] and returned_port is None)
            if returned_port != expected_port and not absent_disabled_cleanup:
                raise MgmtSyncError(
                    "Server allocator release did not match the published Remote Service port. "
                    "Server publication was not deleted; check endpoint ownership."
                )
        with plane.batch():
            if pub["public_port"] is not None:
                plane.conn.execute(
                    "UPDATE port_reservations SET released=1 WHERE public_port=? AND client_id=? AND service_id=?",
                    (pub["public_port"], client["id"], pub["id"]),
                )
            plane.conn.execute("DELETE FROM remote_service_meta WHERE service_id=?", (pub["id"],))
            plane.conn.execute(
                "UPDATE published_services SET released=1, enabled=0, row_version=row_version+1, updated_at=? WHERE id=?",
                (utc_now_iso(), pub["id"]),
            )
        if managed_id is not None:
            record_managed_request_effect(plane.conn, managed_id)
        outcome.update(status="DELETED", released_port=pub["public_port"])
        if expected_epoch is not None:
            outcome.update(server_epoch=expected_epoch,publication_id=pub["id"],
                           publication_generation=int(pub["row_version"]))
        return {"entity": {"type": "remote-service", "id": name, "name": name},
                "operation": "unset", "after": "agent %s remote-service %s" % (machine_id, name)}

    try:
        _mutate_publication(plane, auth, "mgmt unset remote-service %s [agent %s]" % (name, machine_id),
                      "mgmt unset remote service", write)
    except PublicationChanged:
        pass  # No committed no-op revision for an absent/superseded receipt.
    return outcome


def server_report_agent_lifecycle(plane, auth: MgmtAuthContext, body: dict) -> dict:
    """Persist signed Agent presence without changing configuration revision."""
    from drlink_control_plane import agent_heartbeat_fresh

    machine_id = auth.machine_id
    before = _require_managed_host(plane, machine_id)
    state = str((body or {}).get("state") or "connected").strip().lower()
    if state not in ("connected", "disconnected"):
        raise MgmtSyncError("Agent lifecycle state must be connected or disconnected")
    old_state = str(before["agent_lifecycle_state"] or "legacy").strip().lower()
    old_heartbeat = before["agent_heartbeat_at"]
    was_fresh = old_state == "connected" and agent_heartbeat_fresh(old_heartbeat)
    if not plane.refresh_agent_lifecycle(machine_id, state):
        raise MgmtAuthError("unknown Managed Host")
    client = plane.conn.execute(
        "SELECT agent_heartbeat_at, agent_lifecycle_state FROM clients WHERE id = ?",
        (machine_id,),
    ).fetchone()
    # Only an enrolled, MAC-authenticated host receives typed control requests.
    # Legacy Agents ignore this additive response field; no Server publication
    # changes until the Agent executes the ordinary authenticated service API.
    requests = []
    acknowledgements = []
    negotiated = []
    if state == "connected" and auth.client.get("mgmt_mac_key"):
        negotiated = v24.record_managed_request_capabilities(
            plane, machine_id, body.get("remote_service_capabilities", []))
        if "remote_service_results" in body:
            acknowledgements = v24.acknowledge_managed_remote_service_requests(
                plane, machine_id, body["remote_service_results"])
            epochs = {r["id"]: r.get("epoch") for r in body["remote_service_results"]}
            for ack in acknowledgements:
                ack["epoch"] = epochs[ack["id"]]
        v24.promote_activation_pending_requests(plane, machine_id)
        requests = v24.deliver_pending_remote_service_requests(plane, machine_id)
    elif "remote_service_results" in body:
        raise MgmtAuthError("Remote Service request receipts require enrolled authentication")
    # Presence can remain fresh while Server verification is lost during
    # reconciliation. A locally HEALTHY Agent otherwise skips synchronization
    # forever. Request a new runtime report without treating heartbeat as proof.
    from frp_frontend import _port_web_execution
    try:
        verification_missing=any(_port_web_execution(plane,row["id"]) is None
            for row in plane.conn.execute(
                "SELECT p.id FROM published_services p "
                "LEFT JOIN remote_service_meta m ON m.service_id = p.id "
                "WHERE p.client_id = ? AND p.released = 0 AND p.enabled = 1 "
                "AND COALESCE(m.delete_pending, 0) = 0 "
                "AND COALESCE(m.runtime_verified, 0) = 0",(machine_id,)))
    except (ValueError,TypeError,KeyError):
        verification_missing=True
    result = {
        "ok": True,
        "state": client["agent_lifecycle_state"] if client else state,
        "heartbeat_at": client["agent_heartbeat_at"] if client else None,
        "reconcile_required": bool(
            state == "connected" and (not was_fresh or verification_missing)
        ),
        "remote_service_requests": requests,
        "remote_service_acks": acknowledgements,
        "remote_service_capabilities": list(v24.MANAGED_REQUEST_CAPABILITIES),
        "remote_service_negotiated": negotiated,
        "server_epoch": (requests[0]["epoch"] if requests else v24.current_server_epoch(plane))
                        if "epoch_v1" in negotiated else None,
    }
    # Additive owner-only discovery hint, not a grant or activation receipt.
    # The signed v3 review still checks exact selection, plan, identity,
    # retained lease, issuance fence and capacity before reservation.
    if any(k in body for k in ("port_web_retirement_ack","port_web_retirement_result")) and not (state=="connected"
            and auth.client.get("mgmt_mac_key") and body.get("port_web_retirement_v1") is True):
        raise MgmtAuthError("Port retirement acknowledgement requires enrolled capability")
    if state=="connected" and auth.client.get("mgmt_mac_key") and body.get("port_web_retirement_v1") is True:
        from frp_frontend import (port_web_retirement_intent,acknowledge_port_web_retirement_intent,
                                  _PORT_WEB_RETIRE_PREFIX,_unique_json,port_web_execution_delivery,
                                  acknowledge_port_web_agent_absence,_port_web_execution)
        try:
            if "port_web_retirement_ack" in body:
                result["port_web_retirement_ack"]=acknowledge_port_web_retirement_intent(
                    plane,auth,body["port_web_retirement_ack"])
            if "port_web_retirement_result" in body:
                result["port_web_retirement_result"]=acknowledge_port_web_agent_absence(
                    plane,auth,body["port_web_retirement_result"])
            intent=port_web_retirement_intent(plane,auth)
            if intent is not None:
                result["port_web_retirement_intent"]=intent
                receipt=plane.conn.execute("SELECT value FROM system_meta WHERE key=?",
                    (_PORT_WEB_RETIRE_PREFIX+intent["publication_id"],)).fetchone()
                if receipt is not None:
                    stored=json.loads(receipt[0],object_pairs_hook=_unique_json)
                    if stored["intent"]!=intent:
                        raise ValueError("Port retirement receipt changed")
                    result["port_web_retirement_ack"]=stored["ack"]
                    if body.get("port_web_retirement_execution_v1") is True:
                        grant=port_web_execution_delivery(plane,auth,intent)
                        if grant is not None:
                            result["port_web_retirement_execute"]=grant
                        else:
                            executed=_port_web_execution(plane,intent["publication_id"])
                            if executed is not None and executed["intent"]==intent and executed["result"] is not None:
                                result["port_web_retirement_result"]=executed["result"]
        except (ValueError,TypeError,KeyError,OSError) as exc:
            if any(k in body for k in ("port_web_retirement_ack","port_web_retirement_result")):
                raise MgmtSyncError("Port retirement acknowledgement not accepted") from exc
            result.pop("port_web_retirement_intent",None)
            result.pop("port_web_retirement_ack",None)
            result.pop("port_web_retirement_execute",None)
            _LOG.debug("Port retirement delivery withheld: %s",type(exc).__name__)
    if "port_web_release_intents" in body:
        if not (state=="connected" and auth.client.get("mgmt_mac_key")
                and body.get("port_web_retirement_v1") is True):
            raise MgmtAuthError("Port release requires enrolled lifecycle")
        from frp_frontend import port_release_delivery
        try:
            rebind_epoch=(result["server_epoch"] if body.get("port_web_release_epoch_v2") is True
                and "epoch_v1" in negotiated else None)
            result["port_web_release_receipts"]=port_release_delivery(plane,auth,
                body["port_web_release_intents"],rebind_epoch=rebind_epoch)
        except (ValueError,OSError,KeyError,TypeError) as exc:
            raise MgmtSyncError("Port release observation unavailable") from exc
    rollback_capable=(state=="connected" and auth.client.get("mgmt_mac_key")
        and body.get("port_web_rollback_observation_v1") is True and "epoch_v1" in negotiated)
    if "port_web_rollback_ack" in body and (not rollback_capable or not isinstance(body["port_web_rollback_ack"],dict)):
        raise MgmtAuthError("Port rollback observation requires enrolled capability")
    if rollback_capable:
        from frp_frontend import port_rollback_delivery,_PORT_WEB_ROLLBACK_PREFIX
        try:
            if ("port_web_rollback_ack" in body or plane.conn.execute("SELECT 1 FROM system_meta "
                    "WHERE key GLOB ? LIMIT 1",(_PORT_WEB_ROLLBACK_PREFIX+"*",)).fetchone()):
                result.update(port_rollback_delivery(plane,auth,result["server_epoch"],body.get("port_web_rollback_ack")))
        except (ValueError,OSError,KeyError,TypeError,ControlPlaneError) as exc:
            if "port_web_rollback_ack" in body:
                raise MgmtSyncError("Port rollback observation not accepted") from exc
            _LOG.debug("Port rollback observation withheld: %s",type(exc).__name__)
    generation_capable=(rollback_capable and body.get("port_web_rollback_generation_v1") is True)
    if "port_web_rollback_generation_ack" in body and (not generation_capable or
            not isinstance(body["port_web_rollback_generation_ack"],dict)):
        raise MgmtAuthError("Port rollback generation observation requires enrolled capability")
    if "port_web_rollback_child_receipt" in body and (not generation_capable
            or body.get("port_web_rollback_registration_v1") is not True
            or not isinstance(body["port_web_rollback_child_receipt"],dict)):
        raise MgmtAuthError("Port rollback child receipt requires enrolled capability")
    if generation_capable:
        from frp_frontend import port_rollback_generation_delivery,_PORT_WEB_ROLLBACK_GENERATION_PREFIX
        try:
            if ("port_web_rollback_generation_ack" in body or "port_web_rollback_child_receipt" in body
                    or plane.conn.execute("SELECT 1 FROM system_meta "
                    "WHERE key GLOB ? LIMIT 1",(_PORT_WEB_ROLLBACK_GENERATION_PREFIX+"*",)).fetchone()):
                result.update(port_rollback_generation_delivery(plane,auth,result["server_epoch"],
                    body.get("port_web_rollback_generation_ack"),
                    registration_capable=body.get("port_web_rollback_registration_v1") is True,
                    child_receipt=body.get("port_web_rollback_child_receipt")))
        except (ValueError,OSError,KeyError,TypeError,RuntimeError,ControlPlaneError) as exc:
            if "port_web_rollback_generation_ack" in body or "port_web_rollback_child_receipt" in body:
                raise MgmtSyncError("Port rollback generation observation not accepted") from exc
            _LOG.debug("Port rollback generation withheld: %s",type(exc).__name__)
    adoption_capable=(generation_capable and body.get("port_web_rollback_registration_v1") is True
        and body.get("port_web_rollback_adoption_v1") is True)
    if "port_web_rollback_adoption_receipt" in body and (not adoption_capable or
            not isinstance(body["port_web_rollback_adoption_receipt"],dict)):
        raise MgmtAuthError("Port rollback adoption requires enrolled capability")
    if adoption_capable:
        from frp_frontend import port_rollback_adoption_delivery,_PORT_WEB_ROLLBACK_ADOPTION_PREFIX
        try:
            if ("port_web_rollback_adoption_receipt" in body or plane.conn.execute("SELECT 1 FROM system_meta "
                    "WHERE key GLOB ? LIMIT 1",(_PORT_WEB_ROLLBACK_ADOPTION_PREFIX+"*",)).fetchone()):
                adopted=port_rollback_adoption_delivery(plane,auth,result["server_epoch"],
                    body.get("port_web_rollback_adoption_receipt"))
                if adopted:
                    result.pop("port_web_rollback_registration_grant",None)
                    result.update(adopted)
        except (ValueError,OSError,KeyError,TypeError,RuntimeError,ControlPlaneError) as exc:
            if "port_web_rollback_adoption_receipt" in body:
                raise MgmtSyncError("Port rollback adoption receipt not accepted") from exc
            _LOG.debug("Port rollback adoption withheld: %s",type(exc).__name__)
    restart_capable=adoption_capable and body.get("port_web_rollback_restart_v1") is True
    if "port_web_rollback_restart_ack" in body and (not restart_capable
            or not isinstance(body["port_web_rollback_restart_ack"],dict)):
        raise MgmtAuthError("Port rollback restart requires enrolled capability")
    restart_registration_capable=restart_capable and body.get("port_web_rollback_restart_registration_v1") is True
    if "port_web_rollback_restart_proof" in body and (not restart_registration_capable
            or not isinstance(body["port_web_rollback_restart_proof"],dict)):
        raise MgmtAuthError("Port restart registration requires enrolled capability")
    if "port_web_rollback_restart_child" in body and (not restart_registration_capable
            or not isinstance(body["port_web_rollback_restart_child"],dict)):
        raise MgmtAuthError("Port restart child receipt requires enrolled capability")
    restart_continuation_capable=restart_registration_capable and body.get("port_web_rollback_restart_continuation_v1") is True
    if "port_web_rollback_restart_continuation_receipt" in body and (not restart_continuation_capable
            or not isinstance(body["port_web_rollback_restart_continuation_receipt"],dict)):
        raise MgmtAuthError("Port restart continuation requires enrolled capability")
    if restart_capable:
        from frp_frontend import port_rollback_restart_delivery,_PORT_WEB_ROLLBACK_RESTART_PREFIX
        try:
            if ("port_web_rollback_restart_ack" in body or "port_web_rollback_restart_proof" in body
                    or "port_web_rollback_restart_child" in body or "port_web_rollback_restart_continuation_receipt" in body
                    or plane.conn.execute("SELECT 1 FROM system_meta "
                    "WHERE key GLOB ? LIMIT 1",(_PORT_WEB_ROLLBACK_RESTART_PREFIX+"*",)).fetchone()):
                restart=port_rollback_restart_delivery(plane,auth,result["server_epoch"],
                    body.get("port_web_rollback_restart_ack"),registration_capable=restart_registration_capable,
                    registration_proof=body.get("port_web_rollback_restart_proof"),
                    child_receipt=body.get("port_web_rollback_restart_child"),
                    continuation_capable=restart_continuation_capable,
                    continuation_receipt=body.get("port_web_rollback_restart_continuation_receipt"))
                if restart:
                    if any(k in result for k in ("port_web_rollback_registration_grant","port_web_rollback_adoption","port_web_rollback_generation")):
                        raise ValueError("conflicting rollback lifecycle authority")
                    result.update(restart)
        except (ValueError,OSError,KeyError,TypeError,RuntimeError,ControlPlaneError) as exc:
            if any(k in body for k in ("port_web_rollback_restart_ack","port_web_rollback_restart_proof","port_web_rollback_restart_child",
                    "port_web_rollback_restart_continuation_receipt")):
                raise MgmtSyncError("Port rollback restart observation not accepted") from exc
            _LOG.debug("Port rollback restart withheld: %s",type(exc).__name__)
    if state=="connected" and auth.client.get("mgmt_mac_key"):
        from frp_frontend import _managed_relay_selected,_port_web_migrations
        from frp_server_config import load_config
        try:
            candidate=plane.conn.execute(
                "SELECT 1 FROM published_services WHERE client_id=? AND released=0 "
                "AND publication_mode='fqdn' LIMIT 1",(machine_id,)).fetchone()
            if candidate is None:
                candidate=any(m["review"]["owner_id"]==machine_id for m in _port_web_migrations(plane).values())
            if candidate and _managed_relay_selected(plane,load_config(
                    Path(plane.root or '/')/'etc/drlink/config.json')):
                result["web_relay_review_v3"]=True
                result["web_relay_renew_v1"]=True
                # Existing explicit selected qualification only. Older
                # Agents ignore the additive hint, no default activation.
                result["web_relay_promotion_v4"]=True
                result["web_relay_certificate_v5"]=True
                # Do not add periodic v6 polling to normal Relay sessions.
                # This is only a discovery hint; the native owner validates
                # the complete candidate and the enrolled caller separately.
                from frp_frontend import _PORT_WEB_SERVER_ABSENCE_PREFIX,_web_relay_leases_locked
                if (any(plane.conn.execute("SELECT 1 FROM system_meta WHERE key=?",
                        (_PORT_WEB_SERVER_ABSENCE_PREFIX+sid,)).fetchone()
                        for sid in _port_web_migrations(plane))
                        or any(l["scope"]["owner_id"]==machine_id and "port_finalization_authority" in l
                            for l in _web_relay_leases_locked(plane)[0].values())):
                    result["web_relay_port_finalization_v6"]=True
                from frp_frontend import (_PORT_WEB_ROLLBACK_ADOPTION_PREFIX,
                    _port_rollback_holds,_rollback_effect,_rollback_adoption,_rollback_publication_preparation)
                if any(l["scope"]["owner_id"]==machine_id and l["phase"]=="RESERVED"
                        and l.get("rollback_publication_authority",{}).get("state")=="COMMITTED"
                        for l in _web_relay_leases_locked(plane)[0].values()):
                    result["web_relay_rollback_publication_v7"]=True
                if (plane.conn.execute("SELECT 1 FROM system_meta WHERE key GLOB ? LIMIT 1",
                        (_PORT_WEB_ROLLBACK_ADOPTION_PREFIX+"*",)).fetchone()
                        and any(l["scope"]["owner_id"]==machine_id and l["phase"]=="RESERVED"
                            for l in _web_relay_leases_locked(plane)[0].values())):
                    for sid,hold in _port_rollback_holds(plane).items():
                        if _rollback_publication_preparation(plane,sid,hold) is not None:
                            continue
                        effect=_rollback_effect(plane,sid,hold)
                        if effect is not None and effect["state"]=="REGISTRY_COMMITTED":
                            adoption=_rollback_adoption(plane,sid,hold,effect)
                            if (adoption is not None and adoption["receipt"] is not None
                                    and adoption["lease"]["expires_at"]>int(time.time())):
                                result["web_relay_rollback_publication_v7"]=True
                                break
        except (OSError,ValueError,TypeError,KeyError) as exc:
            # Optional discovery must not suppress ordinary presence.
            _LOG.debug('Managed Relay discovery hint withheld: %s',type(exc).__name__)
    return result


DEFERRED_CLAIM = object()
UEI_WORKER_STATES = {'file-v1':'file_ready','native-short-v1':'native_short_ready','native-job-v1':'native_job_ready'}


def _normalize_uei_claim_report(report):
    if (not isinstance(report,dict) or set(report) not in ({'version','profile'},{'version','profile','worker'})
            or type(report['version']) is not int or report['version']!=1
            or ('worker' in report and report['worker'] not in ('file-v1','native-short-v1','native-job-v1'))):
        raise MgmtSyncError('Unsupported account-bound execution protocol')
    profile = report['profile']
    return {'version':1,'profile':None if profile is None else v24.normalize_approved_execution_profile(profile),
            **({'worker':report['worker']} if 'worker' in report else {})}


def server_claim_ai_jobs(plane, auth: MgmtAuthContext, body: dict, defer_claim=None):
    """Claim queued AI jobs for the authenticated Managed Host identity only."""
    machine_id = auth.machine_id
    _require_managed_host(plane, machine_id)
    if 'execution' in (body or {}) and isinstance(body['execution'],dict) and 'renewal' in body['execution']:
        _require_response_key(auth)
        report=body['execution'];public=auth.client.get('mgmt_pubkey')
        if (set(body)!={'execution'} or set(report)!={'version','renewal'}
                or type(report['version']) is not int or report['version']!=1
                or not isinstance(public,str) or not public):
            raise MgmtAuthError('Invalid enrolled execution renewal')
        return {'execution':plane.renew_uei_running_job(machine_id,
            enrollment=hashlib.sha256(public.encode('utf-8')).hexdigest(),request=report['renewal'])}
    if 'execution' in (body or {}):
        # The existing signature/nonce authenticates this request, and the
        # existing response MAC binds the receipt. Record the protocol floor
        # before any legacy queue access (including deferred/bearer claims).
        _require_response_key(auth)
        public = auth.client.get('mgmt_pubkey')
        if not isinstance(public,str) or not public:
            raise MgmtAuthError('Account-bound execution requires enrolled management identity')
        report = _normalize_uei_claim_report(body['execution'])
        enrollment=hashlib.sha256(public.encode('utf-8')).hexdigest()
        worker=report.get('worker') if report['profile'] is not None else None
        with plane.batch():
            plane.record_uei_executor(machine_id,enrollment=enrollment,profile=report['profile'],worker=worker)
            if worker not in UEI_WORKER_STATES:
                return {'execution':{'version':1,'state':'not_ready'},'jobs':[]}
            jobs=plane.claim_uei_jobs(machine_id,enrollment=enrollment)
        if not jobs and defer_claim is not None and (body or {}).get('wait_ms'):
            from drlink_control_plane import clamp_claim_wait_ms
            hold=clamp_claim_wait_ms(body['wait_ms'])/1000.0
            if hold>0 and defer_claim(plane,auth,1,hold,execution={'enrollment':enrollment,'report':report}):
                return DEFERRED_CLAIM
        return {'execution':{'version':1,'state':UEI_WORKER_STATES[worker]},'jobs':jobs}
    plane.assert_legacy_ai_claim_allowed(machine_id)
    platform = (body or {}).get("platform", "posix")
    if platform not in ("posix", "windows"):
        raise MgmtSyncError("unsupported AI executor platform")
    plane.record_ai_executor_platform(machine_id, platform)
    limit = int((body or {}).get("limit") or 4)
    wait_ms = (body or {}).get("wait_ms")
    if defer_claim is not None and wait_ms:
        from drlink_control_plane import clamp_claim_wait_ms
        hold = clamp_claim_wait_ms(wait_ms) / 1000.0
        jobs = plane.claim_ai_jobs(machine_id, limit)
        if not jobs and hold > 0 and defer_claim(plane, auth, limit, hold):
            return DEFERRED_CLAIM
    elif wait_ms:
        # Held claim (AUD-21 step 2): answer when a job is queued, or empty after wait_ms.
        jobs = plane.claim_ai_jobs_held(machine_id, limit, wait_ms=wait_ms)
    else:
        jobs = plane.claim_ai_jobs(machine_id, limit)
    return {"jobs": jobs}


def _uei_report_current(plane, machine_id, execution):
    """The Agent has not reported another approval since this claim was parked."""
    row = plane.conn.execute('SELECT * FROM clients WHERE id=?', (machine_id,)).fetchone()
    report = execution['report']
    try:
        return bool(row and row['ai_execution_version'] == 1
                    and row['ai_execution_enrollment'] == execution['enrollment']
                    and row['ai_execution_worker'] == report['worker']
                    and json.loads(row['ai_execution_profile_json'] or 'null') == report['profile'])
    except ValueError:
        return False


def resume_deferred_ai_claim(plane, auth, limit, expired, execution=None):
    """Continue an already admitted claim, never re-consume its nonce.

    The current DB decides whether work is queued, and the existing claim
    operation rechecks claimant trust, policy and attempt ownership. Return
    None to wait again. Only the admitted request's response key is used.
    ``execution`` is the account-bound report that the parked claim made. A
    newer report (a withdrawal, a changed approval) ends the wait unanswered
    by work: the parked claim must not take a job under the older approval.
    """
    def answer(jobs):
        payload = {"jobs": jobs}
        if execution is not None:
            payload['execution'] = {'version': 1, 'state': UEI_WORKER_STATES[execution['report']['worker']]}
        return 200, _with_response_mac(payload, auth)

    try:
        if execution is not None and not _uei_report_current(plane, auth.machine_id, execution):
            return answer([])
        queued = plane.conn.execute(
            "SELECT 1 FROM ai_jobs WHERE status = 'queued' AND client_id = ? LIMIT 1",
            (auth.machine_id,),
        ).fetchone()
        if queued is not None:
            jobs = (plane.claim_ai_jobs(auth.machine_id, limit) if execution is None
                    else plane.claim_uei_jobs(auth.machine_id, enrollment=execution['enrollment']))
            if jobs:
                return answer(jobs)
        if expired:
            return answer([])
        return None
    except MgmtUnavailableError as exc:
        return 503, {"error": str(exc), "error_class": "SERVER_BUSY"}
    except MgmtAuthError as exc:
        return 403, _public_auth_error(str(exc))
    except MgmtSyncError as exc:
        msg = str(exc)
        if msg.startswith("ERROR:\n"):
            msg = msg[7:].split("\n\n")[0]
        return 400, {"error": msg}
    except ControlPlaneError as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:
        return 500, {"error": str(exc)}


def server_complete_ai_job(plane, auth: MgmtAuthContext, body: dict) -> dict:
    """Complete an AI job belonging to the authenticated Managed Host."""
    machine_id = auth.machine_id
    _require_managed_host(plane, machine_id)
    job_id = str((body or {}).get("id") or "").strip()
    if not job_id:
        raise MgmtSyncError("AI job id is required")
    result = (body or {}).get("result") or {}
    if not isinstance(result, dict):
        raise MgmtSyncError("AI job result must be an object")
    claim_token = (body or {}).get("claim_token")
    attempt_id = (body or {}).get("attempt_id")
    public = auth.client.get('mgmt_pubkey')
    plane.complete_ai_job(
        job_id,
        machine_id,
        result,
        claim_token=claim_token,
        attempt_id=attempt_id,
        uei_enrollment=hashlib.sha256(public.encode('utf-8')).hexdigest() if isinstance(public,str) and public else None,
    )
    return {"ok": True}


def _allocator_registry_state(auth: MgmtAuthContext):
    allocator = getattr(auth, "allocator", None)
    if allocator is None:
        return None
    try:
        with allocator.registry_lock():
            state = allocator.load_registry()
        return state if isinstance(state, dict) else None
    except Exception:
        return None


def _status_registry_owners(plane, auth: MgmtAuthContext) -> tuple[dict, bool]:
    """Return (owners, registry_available).

    When the FRP registry cannot be loaded, ownership checks are skipped so
    a missing registry cannot mass-release valid endpoints.
    """
    from drlink_upgrade_reconcile import load_authoritative_registry, registry_endpoint_owners

    state = _allocator_registry_state(auth)
    if state is None:
        try:
            state, _path, _err = load_authoritative_registry(getattr(plane, "root", None))
        except Exception:
            state = None
    if not isinstance(state, dict):
        return {}, False
    try:
        return registry_endpoint_owners(state), True
    except Exception:
        return {}, False


def _canonical_status_projection(name: str, pub, meta, status: str, reason: str) -> dict:
    endpoint_port = None if pub is None or pub["public_port"] is None else int(pub["public_port"])
    if status == "DEGRADED" and endpoint_port is None:
        pending = 1
    else:
        pending = int((meta["pending_allocation"] if meta is not None else 0) or 0)
    return {
        "name": name,
        "status": status,
        "reason": reason or "",
        "endpoint_port": endpoint_port,
        "pending_allocation": pending,
    }


def server_report_remote_service_status(plane, auth: MgmtAuthContext, body: dict) -> dict:
    """Authenticated Agent runtime/dependency status. Does not allocate ports."""
    from drlink_upgrade_reconcile import (
        effective_remote_service_status,
        retained_detached_port_status,
        _release_stale_port,
    )

    machine_id = auth.machine_id
    client = _require_managed_host(plane, machine_id)
    items = body.get("services") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise MgmtSyncError("services list is required")
    owners, registry_available = _status_registry_owners(plane, auth)

    updated = []
    changed = False

    class UnchangedStatusReport(ControlPlaneError):
        """No database mutation or revision is needed for this status replay."""

    def write():
        nonlocal changed
        with plane.batch():
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                reported = str(item.get("status") or "").strip().upper()
                if reported not in ("HEALTHY", "DEGRADED", "DISABLED"):
                    continue
                verified = bool(item.get("runtime_verified", False))
                reason = str(item.get("reason") or "").strip()
                generation = item.get("runtime_generation")
                try:
                    generation = int(generation) if generation is not None else None
                except (TypeError, ValueError):
                    generation = None
                pub = plane.conn.execute(
                    "SELECT * FROM published_services WHERE client_id = ? AND name = ? COLLATE NOCASE AND released = 0",
                    (client["id"], name),
                ).fetchone()
                if pub is None:
                    continue
                from frp_frontend import retained_detached_port_publication
                if retained_detached_port_publication(plane,pub["id"]):
                    # Legacy status reports cannot rewrite a held detached
                    # publication or release its reserved endpoint. Native
                    # continuation is the separate evidence path.
                    status, reason, _ = retained_detached_port_status(pub, plane)
                    projection = _canonical_status_projection(name, pub, None, status, reason)
                    projection.update(runtime_verified=False,publication_id=pub["id"],
                        publication_generation=int(pub["row_version"]))
                    updated.append(projection)
                    continue
                if pub["publication_mode"] == "fqdn":
                    projection = _canonical_status_projection(name, pub, None,
                        "DEGRADED", "Shared web ingress not qualified.")
                    projection.update(runtime_verified=False, publication_id=pub["id"],
                                      publication_generation=int(pub["row_version"]))
                    updated.append(projection)
                    continue
                # New clients bind a health claim to a specific publication
                # and row version. Older clients omit both fields; retain
                # their existing protocol without treating it as versioned.
                if "publication_id" in item or "publication_generation" in item:
                    reported_version = item.get("publication_generation")
                    if (item.get("publication_id") != pub["id"]
                            or type(reported_version) is not int
                            or reported_version != int(pub["row_version"])):
                        updated.append({
                            "name": name, "status": "DEGRADED",
                            "reason": "Publication generation changed; synchronize before reporting runtime.",
                            "endpoint_port": pub["public_port"],
                            "pending_allocation": int(pub["public_port"] is None),
                            "runtime_verified": False,
                            "publication_id": pub["id"],
                            "publication_generation": int(pub["row_version"]),
                        })
                        continue
                meta = plane.conn.execute(
                    "SELECT * FROM remote_service_meta WHERE service_id = ?",
                    (pub["id"],),
                ).fetchone()
                if meta is None:
                    changed = True
                    plane.conn.execute(
                        "INSERT INTO remote_service_meta"
                        "(service_id, status, pool_class, destination_name, destination_client_id, "
                        "pending_allocation, delete_pending, reason) "
                        "VALUES (?, 'DEGRADED', 'normal', 'this-host', ?, ?, 0, ?)",
                        (
                            pub["id"],
                            pub["client_id"],
                            0 if pub["public_port"] is not None else 1,
                            "Runtime activation pending.",
                        ),
                    )
                    meta = plane.conn.execute(
                        "SELECT * FROM remote_service_meta WHERE service_id = ?",
                        (pub["id"],),
                    ).fetchone()
                status, computed_reason, stale = effective_remote_service_status(
                    plane,
                    pub,
                    meta,
                    owners,
                    agent_runtime={
                        "status": reported,
                        "runtime_verified": verified and reported == "HEALTHY",
                        "reason": reason,
                    },
                    registry_available=registry_available,
                    missing_registry_port_is_stale=False,
                )
                if stale and pub["public_port"] is not None:
                    changed = True
                    _release_stale_port(
                        plane,
                        int(pub["public_port"]),
                        pub,
                        meta,
                        computed_reason,
                    )
                    pub = plane.conn.execute(
                        "SELECT * FROM published_services WHERE id = ?", (pub["id"],)
                    ).fetchone()
                    meta = plane.conn.execute(
                        "SELECT * FROM remote_service_meta WHERE service_id = ?",
                        (pub["id"],),
                    ).fetchone()
                    status, computed_reason, _stale = effective_remote_service_status(
                        plane,
                        pub,
                        meta,
                        owners,
                        agent_runtime={
                            "status": reported,
                            "runtime_verified": False,
                            "reason": reason,
                        },
                        registry_available=registry_available,
                        missing_registry_port_is_stale=False,
                    )
                if meta is None:
                    continue
                extra = computed_reason
                if generation is not None and extra:
                    extra = "%s (generation %s)" % (extra, generation)
                projection = _canonical_status_projection(name, pub, meta, status, extra or "")
                # Return this authenticated client's per-service authoritative
                # routing target. Legacy Agents may have saved a self target
                # in client-state even while the Server owns a LAN route. An
                # Agent must never infer a service binding from an arbitrary
                # catalog object: the Server supplies the exact name, public
                # endpoint, Service Object and destination in one signed ACK.
                if meta["service_object_id"]:
                    svc = plane.conn.execute(
                        "SELECT name FROM service_objects WHERE id=?",
                        (meta["service_object_id"],),
                    ).fetchone()
                    if svc is not None:
                        projection["authoritative_target"] = {
                            "destination": str(meta["destination_name"] or ""),
                            "destination_client_id": meta["destination_client_id"],
                            "service": str(svc["name"]),
                            "host": str(pub["target_host"] or ""),
                            "port": pub["target_port"],
                            "mode": str(pub["target_mode"] or ""),
                        }
                pending = int(projection["pending_allocation"])
                verified_flag = 1 if status == "HEALTHY" else 0
                # Return the Server's *validated* runtime result to the Agent.
                # Omitting this field made the Agent ACK reconciler clear
                # runtime_verified even after a successful live proxy apply,
                # leaving the public view falsely DEGRADED on every sync.
                # Never echo the unvalidated Agent claim; HEALTHY is only
                # computed by effective_remote_service_status above.
                projection["runtime_verified"] = bool(verified_flag)
                projection["publication_id"] = pub["id"]
                projection["publication_generation"] = int(pub["row_version"])
                try:
                    current_verified = int(meta["runtime_verified"] or 0)
                except (KeyError, IndexError, TypeError):
                    current_verified = 0
                if (
                    str(meta["status"] or "") != status
                    or str(meta["reason"] or "") != (extra or "")
                    or int(meta["pending_allocation"] or 0) != pending
                    or current_verified != verified_flag
                ):
                    changed = True
                    _state_transition(
                        plane.conn, "remote_service_meta", pub["id"],
                        frm=str(meta["status"] or "").upper(),
                        frm_reason=str(meta["reason"] or ""), to=status,
                        reason=extra or "",
                        updates={"pending_allocation": pending,
                                 "runtime_verified": verified_flag},
                    )
                updated.append(projection)
            if not changed:
                # Repeated Agent heartbeats still receive the validated status
                # projection, but must not flood the Server's configuration
                # history or invalidate unrelated sourceRevision consumers.
                raise UnchangedStatusReport()
            return {
                "entity": {"type": "remote-service-status", "id": machine_id, "name": machine_id},
                "operation": "status",
                "after": "agent %s status %s" % (machine_id, len(updated)),
            }

    # Runtime status, temporary reachability, and endpoint health are
    # operational projections, not desired configuration. Do not advance
    # sourceRevision, append configuration history, or recompile policy
    # runtime merely because an Agent health report changed. Serialize the
    # projection itself and commit only its operational rows.
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        try:
            write()
        except UnchangedStatusReport:
            # All statuses were validated but no row changed.
            plane._rollback_open_transaction()
        else:
            plane._commit_open_transaction()
    except Exception:
        plane._rollback_open_transaction()
        raise
    return {"updated": updated, "services": updated, "count": len(updated)}


# ---------------------------------------------------------------------------
# Lightweight HTTP server (tests + optional standalone listener)
# ---------------------------------------------------------------------------


class _MgmtHandler(BaseHTTPRequestHandler):
    plane = None
    verifier = None

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _send(self, code: int, payload: dict):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _dispatch(self, method: str, body: bytes):
        # This in-process HTTP server shares a ControlPlane across handlers.
        # Match the production Allocator's request-local SQLite ownership;
        # never dispatch concurrent signed requests on the primary connection.
        with self.plane.request_scope():
            handled = handle_allocator_http(
                self.plane, method, self.path, self.headers, body, verifier=self.verifier
            )
        if handled is None:
            self._send(404, {"error": "not found"})
            return
        self._send(handled[0], handled[1])

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send(200, {"status": "ok"})
            return
        try:
            self._dispatch("GET", b"")
        except Exception as exc:
            self._send(500, {"error": str(exc)})

    def do_POST(self):  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            self._dispatch("POST", raw)
        except Exception as exc:
            self._send(500, {"error": str(exc)})

    def do_DELETE(self):  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or "0")
            self._dispatch("DELETE", self.rfile.read(length) if length else b"")
        except Exception as exc:
            self._send(500, {"error": str(exc)})


def start_mgmt_server(
    plane,
    host: str = "127.0.0.1",
    port: int = 0,
    verifier=None,
    ssl_context=None,
):
    """Start an in-process management HTTP server. Returns (server, base_url, thread)."""

    class Handler(_MgmtHandler):
        pass

    Handler.plane = plane
    Handler.verifier = verifier
    server = socketserver.ThreadingTCPServer((host, port), Handler)
    server.daemon_threads = True
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    bound_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "https" if ssl_context is not None else "http"
    return server, "%s://%s:%s" % (scheme, host, bound_port), thread


def stop_mgmt_server(server) -> None:
    try:
        server.shutdown()
    except (OSError, RuntimeError) as exc:
        _LOG.warning("management server shutdown failed (%s)", type(exc).__name__)
    try:
        server.server_close()
    except OSError as exc:
        _LOG.warning("management server socket close failed (%s)", type(exc).__name__)


def _require_install_grant_support():
    if INSTALL_GRANT is None or EGRESS_CONTROL is None:
        raise MgmtSyncError(
            "This Server does not provide installation grants. No changes were applied."
        )


def _install_grant_cfg(auth):
    allocator = getattr(auth, "allocator", None)
    cfg = getattr(allocator, "cfg", None)
    return cfg if isinstance(cfg, dict) else {}


def _install_grant_proxy_endpoint(cfg: dict) -> dict:
    """Existing management HTTPS origin; Egress's private listener is not public."""
    host = ""
    base = str((cfg or {}).get("allocator_public_url") or "").strip()
    port = 0
    if base:
        parsed = urlparse(base)
        host = parsed.hostname or ""
        port = int(parsed.port or (443 if parsed.scheme == "https" else 0))
    if not host:
        host = str((cfg or {}).get("public_hostname") or "").strip()
    if not port:
        try:
            port = int((cfg or {}).get("allocator_port") or (cfg or {}).get("mgmt_port") or 443)
        except (TypeError, ValueError):
            port = 443
    return {"host": host, "port": port}


DEFAULT_INSTALL_REPOSITORIES = {
    "ubuntu": ("archive.ubuntu.com:80", "archive.ubuntu.com:443",
               "security.ubuntu.com:80", "security.ubuntu.com:443",
               "ports.ubuntu.com:80", "ports.ubuntu.com:443"),
    "debian": ("deb.debian.org:80", "deb.debian.org:443",
               "security.debian.org:80", "security.debian.org:443"),
    "rocky": ("dl.rockylinux.org:80", "dl.rockylinux.org:443"),
    "almalinux": ("repo.almalinux.org:80", "repo.almalinux.org:443"),
    "fedora": ("download.fedoraproject.org:80", "download.fedoraproject.org:443"),
    "amzn": ("cdn.amazonlinux.com:80", "cdn.amazonlinux.com:443"),
    "rhel": ("cdn.redhat.com:443",),
}


def server_open_install_grant(plane, auth, data: dict, *, peer_host: str) -> dict:
    """Open a time-limited installation grant bound to this Agent identity.

    The grant lives in the canonical Internet Access policy the Egress gateway
    enforces, scoped to the observed source and the exact repository endpoints.
    """
    _require_install_grant_support()
    cfg = _install_grant_cfg(auth)
    family = str((data or {}).get("os_family") or "").strip().lower()
    configured = cfg.get("install_repository_allowlist")
    allowlist = (configured if isinstance(configured, dict)
                 else DEFAULT_INSTALL_REPOSITORIES)
    allowed = allowlist.get(family) if family else None
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise MgmtSyncError("The Server has no installation repository scope for this OS family")
    try:
        requested = INSTALL_GRANT._validate_repositories(data.get("repositories"))
        authorized = INSTALL_GRANT._validate_repositories(allowed)
    except INSTALL_GRANT.GrantError as exc:
        raise MgmtSyncError(str(exc)) from None
    if not requested or not set(requested).issubset(set(authorized)):
        raise MgmtSyncError("Requested repositories exceed the Server-authorized OS scope")
    requested_text = ["%s:%d" % (host, port) for host, port in requested]
    store = INSTALL_GRANT.store_path_for(plane)
    try:
        INSTALL_GRANT.purge_expired_grants(plane=plane, store_path=store)
        grant = INSTALL_GRANT.open_grant(
            holder_kind="agent",
            holder_id=str(auth.machine_id),
            source_ip=str(peer_host or ""),
            repositories=requested_text,
            lifetime_sec=data.get("lifetime_sec"),
            plane=plane,
            store_path=store,
        )
    except INSTALL_GRANT.GrantBusyError:
        raise MgmtUnavailableError(
            "ERROR:\nThe installation grant store is temporarily busy.\n\n"
            "Retry the operation shortly. No changes were applied."
        ) from None
    except INSTALL_GRANT.GrantError as exc:
        raise MgmtSyncError(str(exc)) from None
    return {
        "grant_id": grant["id"],
        # One-time relay credential. The grant store persists only its digest;
        # this response travels over the existing signed management channel.
        "session_secret": grant["session_secret"],
        "expires_at": int(grant["expires_at"]),
        "lifetime_sec": int(grant["lifetime_sec"]),
        "repositories": list(grant["repositories"]),
        "proxy": _install_grant_proxy_endpoint(cfg),
    }


def server_close_install_grant(plane, auth, data: dict) -> dict:
    """Close one of this Agent's own grants; another holder's grant is untouched."""
    _require_install_grant_support()
    store = INSTALL_GRANT.store_path_for(plane)
    grant_id = str((data or {}).get("grant_id") or "").strip()
    try:
        record = INSTALL_GRANT.active_grant(grant_id, store_path=store)
    except INSTALL_GRANT.GrantBusyError:
        raise MgmtUnavailableError(
            "ERROR:\nThe installation grant store is temporarily busy.\n\n"
            "Retry the operation shortly. No changes were applied."
        ) from None
    if record is None:
        return {"grant_id": grant_id, "closed": False}
    holder = record.get("holder") or {}
    expected = hashlib.sha256(str(auth.machine_id).encode("utf-8")).hexdigest()
    if holder.get("kind") != "agent" or holder.get("id_sha256") != expected:
        return {"grant_id": grant_id, "closed": False}
    try:
        closed = INSTALL_GRANT.close_grant(grant_id, plane=plane, store_path=store)
    except INSTALL_GRANT.GrantBusyError:
        raise MgmtUnavailableError(
            "ERROR:\nThe installation grant store is temporarily busy.\n\n"
            "Retry the operation shortly. No changes were applied."
        ) from None
    except INSTALL_GRANT.GrantError as exc:
        raise MgmtSyncError(str(exc)) from None
    return {"grant_id": grant_id, "closed": bool(closed)}


_INSTALL_GRANT_PURGE = {"at": 0.0}
_INSTALL_GRANT_PURGE_INTERVAL_SEC = 15.0


def _purge_expired_install_grants(plane) -> None:
    """Remove the leftovers of expired installation grants; at most every 15 s.

    This is housekeeping only. A grant rule carries its own expiry and the
    gateway stops honouring it at that instant (see
    drlink_control_plane.install_grant_rule_is_live). The 15 s interval is a
    cleanup throttle, not a period in which an expired grant still allows new
    or existing connections. It runs after a management request is
    authenticated, and a failure never affects that request.
    """
    if INSTALL_GRANT is None:
        return
    now = time.monotonic()
    if now - _INSTALL_GRANT_PURGE["at"] < _INSTALL_GRANT_PURGE_INTERVAL_SEC:
        return
    _INSTALL_GRANT_PURGE["at"] = now
    try:
        store = INSTALL_GRANT.store_path_for(plane)
        if store.is_file():
            INSTALL_GRANT.purge_expired_grants(plane=plane, store_path=store)
    except Exception as exc:  # pragma: no cover - grants must never break management
        _LOG.warning("install grant purge failed (%s)", type(exc).__name__)


def handle_allocator_http(
    plane,
    method: str,
    path: str,
    headers,
    body: bytes,
    verifier=None,
    peer_host: str = "",
    defer_claim=None,
):
    """Allocator integration hook.

    Returns (status, payload) when the path is a v2.4 management route, else None.
    Authentication is mandatory. There is no machine-id-only or shared-token path.
    """
    parsed = urlparse(path).path
    # Reserve the signing operation names without exposing an installed API.
    # The qualified relay lifecycle must own dispatch, confidential delivery,
    # process staging and cleanup together before these routes are registered.
    if parsed in ("/v1/web-relay/session","/v1/web-relay/material","/v1/web-relay/status","/v1/web-relay/renew","/v1/web-relay/revoke","/v1/web-relay/promote"):
        return None
    bound = _canonical_operation(method, parsed)
    if bound is None:
        return None
    op, canonical_path = bound
    raw = body if body is not None else b""
    try:
        if (isinstance(verifier, AllocatorMgmtVerifier)
                and op in (MGMT.MGMT_OP_AI_JOB_CLAIM, MGMT.MGMT_OP_AI_JOB_COMPLETE)):
            auth = verifier.admit_ai_job(
                plane, headers, raw, op=op, method=method.upper(), path=canonical_path
            )
        else:
            auth = _authenticate_mgmt_api(
                verifier, headers, raw, op=op, method=method.upper(), path=canonical_path
            )
            _require_managed_host(plane, auth.machine_id)
            _commit_auth_nonce(verifier, auth)
        _purge_expired_install_grants(plane)
        # Public Agent connectivity is owned exclusively by the dedicated
        # signed lifecycle operation. Catalog, Remote Service, and other
        # management traffic must not revive or refresh lifecycle presence.
        # AI executor freshness is updated only inside the AI job methods.
        if method.upper() == "GET" and parsed == "/v1/catalog":
            # Never publish authority metadata in an unsigned compatibility reply.
            owner = auth.machine_id if auth.client.get("mgmt_mac_key") else None
            return 200, _with_response_mac(build_catalog_payload(plane, machine_id=owner), auth)
        if method.upper() == "POST" and parsed == "/v1/web-publications":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            return 200, _with_response_mac(server_reserve_pending_web(plane,auth,data),auth)
        if method.upper() == "DELETE" and parsed.startswith("/v1/web-publications/"):
            name = unquote(parsed[len("/v1/web-publications/"):])
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            return 200, _with_response_mac(server_cancel_pending_web(plane,auth,name,data),auth)
        if method.upper() == "POST" and parsed == "/v1/remote-services":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = server_upsert_remote_service(plane, auth, data)
            return 200, _with_response_mac(result, auth)
        if method.upper() == "POST" and parsed == "/v1/remote-services-status":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = server_report_remote_service_status(plane, auth, data)
            return 200, _with_response_mac(result, auth)
        if method.upper() == "POST" and parsed == "/v1/agent-lifecycle":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = server_report_agent_lifecycle(plane, auth, data)
            return 200, _with_response_mac(result, auth)
        if method.upper() == "DELETE" and parsed.startswith("/v1/remote-services/"):
            name = unquote(parsed[len("/v1/remote-services/") :])
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            expected_version = (_parse_expected_publication_version(data["expected_publication_version"])
                                if "expected_publication_version" in data else None)
            if "expected_server_epoch" in data and (not isinstance(data["expected_server_epoch"], str) or not data["expected_server_epoch"]):
                raise MgmtSyncError("Expected Server epoch is required")
            result = server_delete_remote_service(plane, auth, name,
                                                 expected_publication=data.get("expected_publication"),
                                                 expected_version=expected_version,
                                                 managed_request=data.get("managed_request"),
                                                 **({"expected_epoch": data["expected_server_epoch"]}
                                                    if "expected_server_epoch" in data else {}))
            return 200, _with_response_mac(result, auth)
        if method.upper() == "POST" and parsed == "/v1/ai-jobs/claim":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = (server_claim_ai_jobs(plane, auth, data, defer_claim=defer_claim)
                      if defer_claim is not None else server_claim_ai_jobs(plane, auth, data))
            if result is DEFERRED_CLAIM:
                return DEFERRED_CLAIM
            return 200, _with_response_mac(result, auth)
        if method.upper() == "POST" and parsed == "/v1/ai-jobs/complete":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = server_complete_ai_job(plane, auth, data)
            return 200, _with_response_mac(result, auth)
        if method.upper() == "POST" and parsed == "/v1/install-grant":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = server_open_install_grant(plane, auth, data, peer_host=peer_host)
            return 200, _with_response_mac(result, auth)
        if method.upper() == "POST" and parsed == "/v1/install-grant/close":
            data = json.loads(raw.decode("utf-8") or "{}") if raw else {}
            if not isinstance(data, dict):
                return 400, {"error": "invalid JSON"}
            result = server_close_install_grant(plane, auth, data)
            return 200, _with_response_mac(result, auth)
    except MgmtUnavailableError as exc:
        return 503, {"error": str(exc), "error_class": "SERVER_BUSY"}
    except MgmtAuthError as exc:
        return 403, _public_auth_error(str(exc))
    except MgmtSyncError as exc:
        # Must precede ControlPlaneError: MgmtSyncError subclasses it.
        msg = str(exc)
        if msg.startswith("ERROR:\n"):
            msg = msg[7:].split("\n\n")[0]
        return 400, {"error": msg}
    except ControlPlaneError as exc:
        # Operational ControlPlane failures are not auth/re-enroll.
        # Preserve full actionable text (multi-paragraph messages included).
        return 400, {"error": str(exc)}
    except json.JSONDecodeError:
        return 400, {"error": "invalid JSON"}
    except Exception as exc:
        return 500, {"error": str(exc)}
    return None

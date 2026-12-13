#!/usr/bin/env python3
"""Data Relay Link MCP Bridge (MCP Streamable HTTP).

Transport: Streamable HTTP POST /mcp (stateless for 2026-07-28; classic
initialize handshake supported for OpenAI Plugin / older MCP hosts).
Authentication modes:
  Static Bearer — operator-issued drk_ tokens bound to an AI Identity
  OAuth         — built-in OAuth 2.1 authorization server (authorization_code+PKCE
                  S256 and client_credentials) issuing distinct expiring tokens
Protected Resource Metadata: RFC 9728
Authorization uses the canonical v2.4 AI Access model (ai_policy_rules /
authorize_ai_capability_v24) on every tools/call — the same semantics as
public ``test ai-access``. Legacy ai_access_rules are not an authority.
"""
from __future__ import annotations

from html import escape as html_escape
import binascii
import contextlib
import functools
import json
import uuid
from datetime import datetime, timedelta, timezone
import logging
import os
import re
import shutil
import signal
import socket
import sqlite3
import tempfile
import threading
import time
import traceback
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import Any, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlsplit

from drlink_ai_agent import AgentLoop, execute_local
from drlink_db_watch import DbChangeWatcher, get_watcher
from drlink_mcp_server_executor import ExecutorDenied, execute_as_unprivileged_user
from drlink_mcp_runtime import DispatchBudget, read_mcp_request_body, write_mcp_response
from drlink_control_db import ConnectionWriter, ControlPlaneError, resolve_root
from drlink_control_plane import (
    clamp_claim_wait_ms,
    AI_CAPABILITIES,
    ControlPlane,
    ai_job_spool_retention_seconds,
    path_allowed,
    MCP_AUTH_MODEL,
    OAuthPendingCapacityError,
    OAuthScopeError,
)
from frp_client_registry import request_source_ip
import drlink_v24 as v24

MCP_PROTOCOL_VERSION = "2026-07-28"
# A result wait wakes on the completion commit (AUD-21 step 2). When no change
# signal arrives it rereads the database at least this often, so a missed signal
# costs latency and never a result.
RESULT_WAIT_FALLBACK_SECONDS = 1.0
# Handshake-era versions accepted via classic initialize (OpenAI Plugin / older MCP hosts).
HANDSHAKE_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
LATEST_HANDSHAKE_VERSION = "2025-11-25"
MCP_TRANSPORT = "streamable-http"
MCP_SERVER_NAME = "data-relay-link"
MCP_SERVER_VERSION = "2.4.0"
MCP_SERVER_TITLE = "Data Relay Link"
MCP_INSTRUCTIONS = (
    "Data Relay Link MCP Bridge. Tools operate on authorized Managed Hosts; "
    "the Server-self target is optional and separately authorized by AI Access. "
    "OAuth authenticates the AI Identity but never grants permissions. "
    "DRLink re-evaluates AI Identity and AI Access on each tools/call."
)
SERVER_INFO_META = "io.modelcontextprotocol/serverInfo"
WWW_AUTHENTICATE_META = "mcp/www_authenticate"
DEFAULT_LISTEN = "127.0.0.1"
DEFAULT_PORT = 6103
MAX_WORKERS = 32
HEADER_MISMATCH = -32020
UNSUPPORTED_PROTOCOL_VERSION = -32022
INVALID_PARAMS = -32602
LOCAL_ORIGINS = ("http://127.0.0.1", "http://localhost", "https://127.0.0.1", "https://localhost")
PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPS_META = "io.modelcontextprotocol/clientCapabilities"
NAME_BEARING = {"tools/call": "name", "resources/read": "uri", "prompts/get": "name"}
OAUTH_PRIMARY_SCOPE = "drlink.ai"
OAUTH_OPTIONAL_SCOPES = ("offline_access",)
OAUTH_SUPPORTED_SCOPES = (OAUTH_PRIMARY_SCOPE,) + OAUTH_OPTIONAL_SCOPES
# Public linking hints request renewal so a normal connection survives access
# token expiry. This does not widen AI Access or silently upgrade an explicit
# primary-only OAuth grant; the authorization flow still honors requested scopes.
OAUTH_CONNECTION_SCOPE = " ".join(OAUTH_SUPPORTED_SCOPES)
OAUTH_TOOL_SECURITY_SCHEMES = ({"type": "oauth2", "scopes": list(OAUTH_SUPPORTED_SCOPES)},)
# Public MCP/OAuth rate limits and authorize admission key on a trusted source.
# Peer address is the source unless the TCP peer is loopback, in which case the
# local reverse proxy's X-Forwarded-For / X-Real-IP is accepted. Those headers
# must be overwritten by nginx from $remote_addr. Forwarded headers from any
# other peer are ignored.
OAUTH_AUTHORIZE_RATE_LIMIT = 12
OAUTH_AUTHORIZE_RATE_WINDOW_S = 60


def trusted_oauth_source(peer: str, headers) -> str:
    """Admission source for public OAuth authorize.

    Uses the repository trusted-peer rule: forwarded headers count only when the
    TCP peer is loopback. Any other peer is the source itself.
    """
    return str(request_source_ip(peer, headers) or "")


def public_rate_source(peer: str, headers) -> str:
    """Rate-limit identity for public MCP/OAuth surfaces.

    Same trusted-peer rule as authorize admission. An empty identity falls back
    to the socket peer so the bucket stays finite.
    """
    source = trusted_oauth_source(peer, headers)
    if source:
        return source
    text = str(peer or "").strip()
    return text or "unknown"


def safe_redirect_location(location: str) -> str:
    """Return ``location`` unchanged, or raise ValueError if it could split the HTTP response.

    ``BaseHTTPRequestHandler.send_header`` does not validate values, so a stored redirect URI
    from an earlier release that contains CR/LF/NUL must never reach a Location header.
    """
    text = str(location or "")
    if any(ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in text):
        raise ValueError("redirect location contains control characters")
    return text


def oauth_operator_approval_command(plane: ControlPlane, pending_id: str, *, unbound: bool) -> str:
    """Display-only operator command; this never grants or approves OAuth access.

    A new DCR/CIMD client has no trustworthy Identity until the operator binds
    it. An explicit deployment hint is accepted only for an enabled, verified
    Identity, and is never taken from the untrusted OAuth client request.
    """
    name = "<AI-IDENTITY>"
    if pending_id and not unbound:
        bound = plane.conn.execute(
            "SELECT p.name FROM ai_oauth_pending r JOIN ai_principals p ON p.id=r.principal_id WHERE r.id=?",
            (pending_id,),
        ).fetchone()
        if bound is not None and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", bound["name"]):
            name = bound["name"]
    elif pending_id:
        candidate = os.environ.get("DRLINK_MCP_OAUTH_OPERATOR_IDENTITY", "").strip()
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", candidate):
            principal = plane.get_principal(candidate)
            if (principal is not None and int(principal["enabled"] or 0)
                    and str(principal["credential_status"] or "").lower() in ("verified", "active")):
                name = principal["name"]
    return "sudo drlink set ai-identity %s approve %s" % (name, pending_id or "<PENDING-ID>")


def oauth_pending_approval_page(pending_id: str, command: str, continue_path: str) -> str:
    """One consistent, copyable operator instruction for initial and pending consent."""
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>Approve MCP connection in DRLink CLI</title></head><body>"
        "<h1>Approve MCP connection in DRLink CLI</h1>"
        "<p>Pending request ID:</p><pre>%s</pre>"
        "<p>Copy this ID. On the DRLink Server, run sudo drlink set ai-identity, "
        "select or name the Identity and paste it into the Pending request ID prompt. "
        "Review the request and approve it.</p>"
        "<p>Alternatively, use the following operator command (replace the Identity placeholder if shown):</p>"
        "<pre>%s</pre>"
        "<p>After CLI approval, select Retry to finish the connection.</p>"
        "<p><a href='%s'>Retry</a></p>"
        "<p>This is a consent page, not a management UI.</p>"
        "</body></html>"
    ) % (html_escape(pending_id), html_escape(command), html_escape(continue_path, quote=True))


# name, title, description, props, annotations
TOOL_DEFS = (
    (
        "get_server",
        "Get Local DRLink Server",
        "Discover this DRLink Server and, if authorized, the configured execution account and default cwd; query before working",
        {},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "server_read_file",
        "Read Server-local file",
        "Read a scoped file through the operator-selected Server execution profile and OS account",
        {"path": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "server_write_file",
        "Write Server-local file",
        "Write a scoped development file; requires file-write AI Access and Server executor opt-in",
        {"path": "string", "content": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "server_delete_file",
        "Delete Server-local file",
        "Delete a scoped development file; requires file-write AI Access and Server executor opt-in",
        {"path": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "server_git",
        "Run Server Git command",
        "Run Git argv in the selected Server OS account. Full-control supports add, commit, "
        "push and other Git operations; the restricted profile permits read-only probes. "
        "Requires current command-exec AI Access and an approved initial cwd. "
        "Full-control commands have the account's OS authority; cwd is not a sandbox.",
        {"type": "object", "properties": {
            "cwd": {"type": "string", "minLength": 1, "description": "Absolute initial working directory; omit to use the approved default reported by get_server"},
            "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                     "description": "Argument vector beginning with git"},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 1000},
        }, "required": ["argv"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_run",
        "Run Server command",
        "Run general argv in the operator-selected OS account when full-control is enabled. "
        "The restricted profile permits selected developer tests only. Requires command-exec "
        "AI Access for the initial cwd; cwd is not a filesystem sandbox. Returns job_id, "
        "state and bounded output; use server_job_poll/input/stop for running jobs.",
        {"type": "object", "properties": {
            "cwd": {"type": "string", "minLength": 1, "description": "Absolute initial working directory; omit to use the approved default reported by get_server"},
            "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 1000},
        }, "required": ["argv"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_exec",
        "Execute Server shell command",
        "Execute a shell command in the operator-selected OS account with explicit full-control "
        "opt-in and current command-exec AI Access. Supports pipelines and service/package/deployment "
        "commands within that account's OS permissions. Root requires a separate local operator "
        "opt-in. Initial cwd is not a filesystem sandbox. Returns job_id and bounded output.",
        {"type": "object", "properties": {
            "cwd": {"type": "string", "minLength": 1, "description": "Absolute initial working directory; omit to use the approved default reported by get_server"},
            "command": {"type": "string", "minLength": 1},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 1000},
        }, "required": ["command"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_job_poll",
        "Read Server job output",
        "Read the authenticated identity's job state and output using byte cursors. Every call "
        "rechecks current AI Access and execution profile. Each stream retains at most 1 MiB; "
        "pages contain at most 64 KiB and report cursor eviction; data_b64 preserves exact bytes. "
        "Completed jobs remain for "
        "up to ten minutes, or until the bounded registry reclaims the oldest completed job.",
        {"type": "object", "properties": {
            "job_id": {"type": "string", "minLength": 1},
            "stdout_cursor": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807, "default": 0},
            "stderr_cursor": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807, "default": 0},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
        }, "required": ["job_id"], "additionalProperties": False},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "server_job_input",
        "Send Server job input",
        "Send UTF-8 stdin or EOF to the authenticated identity's job after current AI Access "
        "and profile checks. Input is bounded to 64 KiB; use accepted_bytes to retry unaccepted "
        "input. EOF closes stdin only after the submitted data has been accepted.",
        {"type": "object", "properties": {
            "job_id": {"type": "string", "minLength": 1},
            "data": {"type": "string", "default": ""},
            "eof": {"type": "boolean", "default": False},
        }, "required": ["job_id"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_job_stop",
        "Stop Server job",
        "Stop the authenticated identity's Server process job and collect its final state. "
        "Requires current command-exec AI Access and the same execution profile.",
        {"type": "object", "properties": {
            "job_id": {"type": "string", "minLength": 1},
        }, "required": ["job_id"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": True},
    ),
    (
        "list_hosts",
        "List Managed Hosts",
        "List Managed Hosts this identity may target; use the exact returned name or client_id as endpoint",
        {},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "get_host",
        "Get Managed Host",
        "Get one Managed Host by exact returned name or full Client ID (not a prefix)",
        {"endpoint": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "get_system_info",
        "Get system info",
        "Read uname/system identity from a Managed Host",
        {"endpoint": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "exec",
        "Execute command",
        "Run a shell command on a Managed Host",
        {"endpoint": "string", "command": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "job_start",
        "Start long job",
        "Start a long-running command on a Managed Host as a durable background job and return its job_id. "
        "Read output with job_poll. Requires an Agent that supports the job API; plain exec is unchanged.",
        {"type": "object", "additionalProperties": False, "required": ["endpoint", "command"],
         "properties": {
             "endpoint": {"type": "string", "description": "Exact name or full client_id returned by list_hosts; no ID prefixes."},
             "command": {"type": "string"},
             "execution_timeout": {"type": "integer", "minimum": 1, "maximum": 86400,
                                   "description": "Execution deadline in seconds (default 3600). Requests above the Server, Agent, or matched Rule cap are denied."}}},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "job_poll",
        "Poll long job",
        "Read state and bounded output (byte cursors) of a job started with job_start; re-authorized on every call.",
        {"type": "object", "additionalProperties": False, "required": ["job_id"],
         "properties": {
             "job_id": {"type": "string"},
             "stdout_cursor": {"type": "integer", "minimum": 0},
             "stderr_cursor": {"type": "integer", "minimum": 0},
             "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000}}},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "job_input",
        "Send job input",
        "Write bounded stdin bytes (base64) to a running job and optionally close stdin (eof).",
        {"type": "object", "additionalProperties": False, "required": ["job_id"],
         "properties": {
             "job_id": {"type": "string"},
             "data_b64": {"type": "string"},
             "eof": {"type": "boolean"}}},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "job_stop",
        "Stop long job",
        "Stop a running job gracefully, then force-kill after a bounded grace period.",
        {"type": "object", "additionalProperties": False, "required": ["job_id"],
         "properties": {"job_id": {"type": "string"}}},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "read_file",
        "Read file",
        "Read a file within allowed path scopes",
        {"endpoint": "string", "path": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "write_file",
        "Write file",
        "Write a file within allowed path scopes",
        {"endpoint": "string", "path": "string", "content": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "delete_file",
        "Delete file",
        "Delete a regular file within allowed path scopes",
        {"endpoint": "string", "path": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "upload_file",
        "Upload file",
        "Upload bytes to an allowed path",
        {"endpoint": "string", "path": "string", "content": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "download_file",
        "Download file",
        "Download a file from an allowed path",
        {"endpoint": "string", "path": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "list_processes",
        "List processes",
        "List processes on a Managed Host",
        {"endpoint": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
)

MANAGED_JOB_TOOLS = frozenset({"job_start", "job_poll", "job_input", "job_stop"})
# Arguments only the Server itself may put on an Agent `exec` payload. A model-supplied
# `exec` call carrying any of them is refused: the managed job tools assign owner, host,
# job key and the Agent capability, and enforce the Server/Agent/Rule timeout caps.
INTERNAL_EXEC_ARGUMENTS = frozenset({
    "op", "job_key", "owner", "host_id", "job_command", "execution_timeout",
    "agent_max_execution_seconds",
})
DEFAULT_JOB_EXECUTION_SECONDS = 3600
MAX_JOB_EXECUTION_SECONDS = 24 * 3600
MAX_JOB_POLL_WAIT_MS = 5000
# Keep the server bound aligned with the Agent's default supervisor limit. The
# database reservation makes this aggregate across Bridge workers.
MAX_SERVER_ACTIVE_JOBS_PER_HOST = 8
MAX_SERVER_ACTIVE_JOBS_PER_PRINCIPAL = 8
JOB_RESULT_LOST = frozenset({"TIMEOUT", "EXPIRED", "CANCELLED", "RECOVERY_REQUIRED"})
JOB_SWEEP_GRACE_SECONDS = 3600
DEFAULT_JOB_SWEEP_SECONDS = 30


def _result_payload(result: dict):
    """Parsed JSON body of a tool result, or None when it is not JSON."""
    try:
        return json.loads(result["content"][0]["text"])
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def _result_text(result: dict) -> str:
    try:
        return str(result["content"][0]["text"])
    except (KeyError, IndexError, TypeError):
        return ""


def _input_schema(props: dict) -> dict:
    if props.get("type") == "object" and isinstance(props.get("properties"), dict):
        return json.loads(json.dumps(props))
    schema_props = {key: ({"type": "array", "items": {"type": "string"}}
                          if kind == "array" else {"type": kind})
                    for key, kind in props.items()}
    if "endpoint" in schema_props:
        schema_props["endpoint"]["description"] = "Exact name or full client_id returned by list_hosts; no ID prefixes. server:self is separately authorized."
    schema = {"type": "object", "properties": schema_props}
    if props:
        schema["required"] = list(props)
    return schema


SERVER_TOOLS = frozenset(entry[0] for entry in TOOL_DEFS
                         if entry[0] == "get_server" or entry[0].startswith("server_"))
SERVER_ARGUMENT_SCHEMAS = {
    entry[0]: dict(_input_schema(entry[3]), additionalProperties=False)
    for entry in TOOL_DEFS if entry[0] in SERVER_TOOLS
}
_NATIVE_ACCOUNT_TOOLS = frozenset({"server_run", "server_exec", "server_git",
                                   "server_read_file", "server_write_file", "server_delete_file"})
_ACCOUNT_ALIASES = frozenset({"exec", "read_file", "write_file", "delete_file",
                               "upload_file", "download_file", "list_processes"})
_RUN_AS_SCHEMA = {"type": "string", "minLength": 1,
                  "description": "Optional approved OS account. Omit for the rule default; use get_server to discover authorized accounts. Never retry as root just because a command failed."}
for _name in _NATIVE_ACCOUNT_TOOLS:
    SERVER_ARGUMENT_SCHEMAS[_name]["properties"]["run_as"] = dict(_RUN_AS_SCHEMA)


def _server_argument_error(name: str, arguments: dict) -> Optional[str]:
    """Validate the published Native process schemas without a new dependency."""
    if not isinstance(arguments, dict):
        return "Native tool arguments must be an object"
    schema = SERVER_ARGUMENT_SCHEMAS.get(name)
    if schema is None:
        return None
    props = schema["properties"]
    if any(key not in props for key in arguments):
        return "Unexpected Native tool argument"
    if any(key not in arguments for key in schema.get("required", [])):
        return "Required Native tool argument is missing"
    for key, value in arguments.items():
        spec = props[key]
        kind = spec["type"]
        valid = ((kind == "string" and isinstance(value, str))
                 or (kind == "integer" and isinstance(value, int) and not isinstance(value, bool))
                 or (kind == "boolean" and isinstance(value, bool))
                 or (kind == "array" and isinstance(value, list)
                     and all(isinstance(item, str) for item in value)))
        if not valid:
            return "Invalid Native argument type: " + key
        if kind == "integer" and not spec.get("minimum", value) <= value <= spec.get("maximum", value):
            return "Native numeric option is outside its bounds: " + key
        if kind == "string" and len(value) < spec.get("minLength", 0):
            return "Native string argument is empty: " + key
        if kind == "array" and not spec.get("minItems", 0) <= len(value) <= 4096:
            return "Invalid Native argument vector length"
    return None


ENDPOINT_TOOLS = frozenset(
    {
        "get_system_info",
        "exec",
        "read_file",
        "write_file",
        "delete_file",
        "upload_file",
        "download_file",
        "list_processes",
    }
)


def _server_info():
    return {
        "name": MCP_SERVER_NAME,
        "title": MCP_SERVER_TITLE,
        "version": MCP_SERVER_VERSION,
    }


def _with_server_meta(result):
    payload = dict(result) if isinstance(result, dict) else {"value": result}
    meta = dict(payload.get("_meta") or {})
    meta[SERVER_INFO_META] = _server_info()
    payload["_meta"] = meta
    return payload


def _jsonrpc_error(req_id, code, message, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


LOG = logging.getLogger("drlink.mcp_bridge")
# Exception types whose message is safe to log (no caller-controlled secrets).
_LOGGABLE_DETAIL_TYPES = (sqlite3.Error, OSError, TimeoutError)


def _new_correlation_id() -> str:
    return "mcp-" + os.urandom(6).hex()


class _DispatchedJobError(Exception):
    """An error after enqueue: the job may have run, so the call must not be retried."""

    def __init__(self, job_id: str, correlation_id: str):
        super().__init__("dispatched job failed")
        self.job_id = job_id
        self.correlation_id = correlation_id


# AUD-21 D5: how many endpoint dispatches one Bridge worker process lets run at once.
DEFAULT_DISPATCH_BUDGET = 64
BUSY_RETRY_AFTER_MS = 1000
_BUSY_LOG_EVERY = 100


def _dispatch_budget_from_env() -> int:
    raw = os.environ.get("DRLINK_MCP_DISPATCH_BUDGET", "").strip()
    if not raw:
        return DEFAULT_DISPATCH_BUDGET
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        LOG.warning("DRLINK_MCP_DISPATCH_BUDGET must be an integer >= 1; using %d", DEFAULT_DISPATCH_BUDGET)
        return DEFAULT_DISPATCH_BUDGET
    return value


class _BusyError(Exception):
    """The worker is at its dispatch budget: nothing was audited or enqueued, so a retry is safe."""


def _log_internal_error(exc: BaseException, *, tool: str, correlation_id: Optional[str] = None,
                        job_id: Optional[str] = None, what: str = "internal error") -> str:
    """Record why a tools/call became `internal error`; return a correlation id.

    The JSON-RPC response stays generic. The log carries the exception class,
    the innermost frames and, only for DB/OS errors, a short message. Arguments,
    tokens and caller-supplied text are never logged, and the tool name is
    reduced to a known value so it cannot inject log lines.
    """
    correlation_id = correlation_id or _new_correlation_id()
    known_tools = {entry[0] for entry in TOOL_DEFS}
    safe_tool = tool if tool in known_tools else "unknown"
    frames = traceback.extract_tb(exc.__traceback__)[-6:]
    where = " <- ".join(
        "%s:%s:%s" % (os.path.basename(frame.filename), frame.lineno, frame.name)
        for frame in reversed(frames)
    ) or "-"
    detail = ""
    if isinstance(exc, _LOGGABLE_DETAIL_TYPES):
        detail = " detail=%r" % (str(exc)[:200],)
    LOG.error(
        "mcp tools/call %s cid=%s%s tool=%s exc=%s.%s%s where=%s",
        what,
        correlation_id,
        " job=%s" % job_id if job_id else "",
        safe_tool,
        type(exc).__module__,
        type(exc).__name__,
        detail,
        where,
    )
    return correlation_id


def _jsonrpc_result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": _with_server_meta(result)}


def _text_result(text: str, *, is_error: bool = False) -> dict:
    out = {"content": [{"type": "text", "text": text}], "resultType": "complete"}
    if is_error:
        out["isError"] = True
    return out


def _structured_result(data, *, text: Optional[str] = None, is_error: bool = False) -> dict:
    """Return text content plus structuredContent for hosts that prefer typed results."""
    if text is None:
        text = json.dumps(data, indent=2)
    structured = data if isinstance(data, dict) else {"value": data}
    out = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "resultType": "complete",
    }
    if is_error:
        out["isError"] = True
    return out


def _tool_descriptor(name: str, title: str, desc: str, props: dict, annotations: dict) -> dict:
    input_schema = (json.loads(json.dumps(SERVER_ARGUMENT_SCHEMAS[name]))
                    if name in SERVER_ARGUMENT_SCHEMAS else _input_schema(props))
    if name in _ACCOUNT_ALIASES:
        input_schema["properties"]["run_as"] = dict(_RUN_AS_SCHEMA, description=
            _RUN_AS_SCHEMA["description"] + " Currently supported for server:self only.")
    return {
        "name": name,
        "title": title,
        "description": desc,
        "inputSchema": input_schema,
        "annotations": dict(annotations),
        "securitySchemes": [dict(s) for s in OAUTH_TOOL_SECURITY_SCHEMES],
    }


def _header(headers, name: str) -> str:
    return headers.get(name) or headers.get(name.lower()) or headers.get(name.title()) or ""


def _decode_mcp_header(value: str) -> str:
    text = str(value or "")
    if text.startswith("=?base64?") and text.endswith("?="):
        import base64

        try:
            return base64.b64decode(text[len("=?base64?") : -2]).decode("utf-8")
        except Exception:
            return text
    return text


def _requested_protocol(body: dict, headers) -> Optional[str]:
    """Best-effort protocol version from classic initialize params, _meta, or HTTP header."""
    params = body.get("params") if isinstance(body.get("params"), dict) else None
    if isinstance(params, dict):
        classic = params.get("protocolVersion")
        if isinstance(classic, str) and classic.strip():
            return classic.strip()
        meta = params.get("_meta")
        if isinstance(meta, dict):
            modern = meta.get(PROTOCOL_VERSION_META)
            if isinstance(modern, str) and modern.strip():
                return modern.strip()
    hdr = _header(headers, "MCP-Protocol-Version")
    return hdr.strip() if hdr else None


def _is_handshake_version(version: Optional[str]) -> bool:
    return isinstance(version, str) and version in HANDSHAKE_PROTOCOL_VERSIONS


def _is_modern_version(version: Optional[str]) -> bool:
    return isinstance(version, str) and version == MCP_PROTOCOL_VERSION


def _negotiate_handshake_version(requested: Optional[str]) -> Optional[str]:
    if not requested:
        return LATEST_HANDSHAKE_VERSION
    if requested in HANDSHAKE_PROTOCOL_VERSIONS:
        return requested
    # MCP lifecycle: when the requested version is not supported the server answers with a
    # version it does support (the latest) and the client decides whether to continue.
    return LATEST_HANDSHAKE_VERSION

class SharedRateLimiter:
    """Per-source request budgets shared by the Bridge worker processes (AUD-21 D7).

    Each worker used to count in its own memory, which would multiply every limit by the number
    of workers; dividing the limit by the number of workers would reject legitimate bursts when
    the kernel spreads connections unevenly. The counters live in a private SQLite file that is
    not durable (``synchronous=OFF``) and is removed with the supervisor, so they reset with the
    service exactly as the in-memory counters did.
    """

    _PRUNE_EVERY = 500

    def __init__(self, path: str):
        self.path = path
        # One connection per limiter, used by one thread at a time (the lock is held for a
        # few microseconds); BEGIN IMMEDIATE serializes the worker processes with each other.
        self._lock = threading.Lock()
        self._calls = 0
        self._connection = sqlite3.connect(
            path, timeout=5.0, isolation_level=None, check_same_thread=False
        )
        # The workers start together and open the new file at the same moment. Switching it to
        # WAL can answer "database is locked" at once instead of waiting (about one open in
        # eight), which killed the worker at startup; retry within the same 5 s budget.
        deadline = time.monotonic() + 5.0
        while True:
            try:
                self._connection.execute("PRAGMA journal_mode=WAL")
                self._connection.execute("PRAGMA synchronous=OFF")
                self._connection.execute(
                    "CREATE TABLE IF NOT EXISTS rate_hits("
                    "key TEXT PRIMARY KEY, window_start REAL NOT NULL, hits INTEGER NOT NULL)"
                )
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

    def limited(self, key: str, *, limit: int, window_s: float, now: Optional[float] = None) -> bool:
        """Count one hit for ``key``; True when this hit is over ``limit`` in the current window."""
        now = time.time() if now is None else now
        with self._lock:
            return self._count(self._connection, key, limit, window_s, now)

    def _count(self, connection, key: str, limit: int, window_s: float, now: float) -> bool:
        with ConnectionWriter(connection).batch():
            row = connection.execute(
                "SELECT window_start, hits FROM rate_hits WHERE key = ?", (key,)
            ).fetchone()
            if row is None or now - row[0] >= window_s:
                connection.execute(
                    "INSERT INTO rate_hits(key, window_start, hits) VALUES (?, ?, 1) "
                    "ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, hits = 1",
                    (key, now),
                )
                over = False
            else:
                hits = int(row[1]) + 1
                connection.execute("UPDATE rate_hits SET hits = ? WHERE key = ?", (hits, key))
                over = hits > limit
            self._calls += 1
            if self._calls % self._PRUNE_EVERY == 0:
                connection.execute("DELETE FROM rate_hits WHERE ? - window_start > 3600", (now,))
        return over


class MCPBridge:
    def __init__(self, root: Optional[str] = None, plane: Optional[ControlPlane] = None, *, auto_agents: bool = False):
        self.root = root or resolve_root()
        self.plane = plane or ControlPlane(self.root)
        self.running_ops = {}
        self._lock = threading.Lock()
        self._sweep_stop = threading.Event()
        self._sweeper: Optional[threading.Thread] = None
        self._agents = {}
        self._agent_stop = threading.Event()
        self._job_results = {}
        self.listen_host = DEFAULT_LISTEN
        self.listen_port = DEFAULT_PORT
        # Production default is False: Managed Host workers claim jobs themselves.
        # auto_agents is a hermetic test seam only (see refresh_local_agents).
        self.auto_agents = auto_agents
        # Set by serve() in worker processes (AUD-21 D7); a single process keeps these defaults.
        self.worker_index = 0
        self.worker_count = 1
        self._shared_rate: Optional[SharedRateLimiter] = None
        # AUD-21 D5: per-process call budget for endpoint (Agent queue) dispatches.
        self.dispatch_budget = _dispatch_budget_from_env()
        self._dispatch_admission = DispatchBudget(self.dispatch_budget)
        self.busy_refused = 0
        self._busy_lock = threading.Lock()

    @contextlib.contextmanager
    def _dispatch_slot(self, tool: str):
        """Hold one dispatch slot for the whole call, or refuse with `_BusyError`.

        Counted: only calls that reach the Agent job queue. A refusal happens before the
        intent row and the enqueue, so it leaves no audit row and no job; it is only
        counted and logged (first refusal, then every 100th; never with arguments).
        """
        if not self._dispatch_admission.try_acquire():
            with self._busy_lock:
                self.busy_refused += 1
                refused = self.busy_refused
            inflight = self._dispatch_admission.inflight
            if refused == 1 or refused % _BUSY_LOG_EVERY == 0:
                LOG.warning("mcp dispatch busy: refused=%d budget=%d inflight=%d tool=%s",
                            refused, self.dispatch_budget, inflight, tool)
            raise _BusyError()
        try:
            yield
        finally:
            self._dispatch_admission.release()

    def warm_up(self) -> None:
        """Build lazily created state once, so the first real calls do not pay for it."""
        try:
            import drlink_mcp_full_control  # noqa: F401

            with self.plane.request_scope():
                v24.evaluate_ai_access_v24(self.plane, identity="", destination="", permission="")
                self.plane.status()
                self.canonical_resource()
        except Exception:  # warm-up never decides anything and must not stop a worker
            logging.getLogger(__name__).debug("warm-up skipped", exc_info=True)

    def _full_control_runtime(self, full):
        """The one runtime: in this process, or the shared one when workers are running."""
        path = os.environ.get("DRLINK_MCP_FULLCONTROL_SOCKET", "")
        with self._lock:
            if path:
                remote = getattr(self, "_remote_full", None)
                if remote is None or remote.path != path:
                    remote = self._remote_full = full.RemoteFullControlRuntime(path)
                return remote
            if not hasattr(self, "_native_full"):
                self._native_full = full.FullControlRuntime(policy_root=self.root)
            return self._native_full

    def _native_public_url(self) -> Optional[str]:
        """Opt-in public identity for the separately deployed Native Server MCP.

        A direct-mode FRP Server cannot advertise MCP on its FRP TCP/443
        listener. This *only* selects the authority of an independently
        routed HTTPS Native MCP preview. The default product URL logic and
        Direct-mode fail-closed guard are never changed.
        """
        if os.environ.get("DRLINK_MCP_SERVER_SELF_ENABLED") != "1":
            return None
        raw = str(os.environ.get("DRLINK_MCP_NATIVE_PUBLIC_URL") or "").strip()
        if not raw:
            return None
        try:
            u = urlsplit(raw)
            name = u.hostname or ""
            port = u.port
            import ipaddress
            if (u.scheme != "https" or u.username or u.password or
                    not name or "." not in name or u.path not in ("/mcp", "/access/mcp") or
                    u.query or u.fragment or u.netloc.endswith("@") or
                    name in ("localhost", "localhost.localdomain")):
                raise ValueError("invalid HTTPS MCP authority")
            try:
                ipaddress.ip_address(name)
            except ValueError:
                pass
            else:
                raise ValueError("public MCP authority cannot be an IP address")
            if (port is not None and port < 1):
                raise ValueError("invalid public HTTPS port")
            canonical_host = name.encode("idna").decode("ascii").lower()
            if not all(
                len(label) in range(1, 64) and label[0].isalnum() and
                label[-1].isalnum() and all(c.isalnum() or c == "-" for c in label)
                for label in canonical_host.split(".")
            ):
                raise ValueError("invalid public hostname")
        except (ValueError, UnicodeError):
            raise ControlPlaneError("Invalid configured Native Server MCP HTTPS URL") from None
        suffix = (":%s" % port) if port and port != 443 else ""
        return "https://" + canonical_host + suffix + u.path

    def canonical_public_base(self) -> str:
        """Issuer/resource base from configured control identity, never request Host."""
        native = self._native_public_url()
        if native:
            return native[:-4]
        url = self.plane.mcp_public_url()
        if url and url != "Not configured":
            return url[:-4] if url.endswith("/mcp") else url.rstrip("/")
        return "http://%s:%s" % (self.listen_host, self.listen_port)

    def canonical_resource(self) -> str:
        native = self._native_public_url()
        if native:
            return native
        url = self.plane.mcp_public_url()
        if url and url != "Not configured":
            return url
        return self.canonical_public_base() + "/mcp"

    def _require_canonical_resource(self, resource: str) -> str:
        wanted = self.canonical_resource()
        if str(resource or "") != wanted:
            raise ControlPlaneError("resource must be exactly %s" % wanted)
        return wanted

    def close(self) -> None:
        self._sweep_stop.set()
        if self._sweeper is not None and self._sweeper.is_alive():
            self._sweeper.join(timeout=5)
        self._agent_stop.set()
        native = getattr(self, "_native_full", None)
        if native is not None:
            native.close()
        for _cid, (_stop, thread) in list(self._agents.items()):
            thread.join(timeout=1)
        self._agents.clear()

    def refresh_local_agents(self, base_url: Optional[str] = None) -> None:
        """Test-only: start in-process AgentLoop threads for connected clients.

        Production MCP Bridge must never impersonate Managed Hosts. This method
        requires both auto_agents=True and DRLINK_AI_TEST_LOCAL_AGENTS=1.
        """
        if not self.auto_agents:
            return
        if os.environ.get("DRLINK_AI_TEST_LOCAL_AGENTS") != "1":
            raise RuntimeError(
                "refresh_local_agents is a hermetic test seam only; "
                "set DRLINK_AI_TEST_LOCAL_AGENTS=1 or run a real Managed Host worker"
            )
        url = base_url or ("http://127.0.0.1:%s" % self.listen_port)
        for client in self.plane.connected_clients():
            cid = client["id"]
            if cid in self._agents:
                continue
            token = self.plane.issue_agent_credential(cid, rotate=True)
            if not token:
                continue
            stop = threading.Event()

            def _run(token=token, stop=stop, url=url):
                loop = AgentLoop(url, token, stop_event=stop)
                while not stop.is_set() and not self._agent_stop.is_set():
                    try:
                        loop.run_once()
                    except (binascii.Error, UnicodeError, ValueError):
                        # Invalid Basic credentials continue to normal client
                        # authentication failure handling below.
                        pass
                    stop.wait(0.05)

            thread = threading.Thread(target=_run, daemon=True, name="drlink-ai-agent-%s" % cid[:8])
            thread.start()
            self._agents[cid] = (stop, thread)

    def authenticate(self, headers) -> Optional[Any]:
        auth = _header(headers, "Authorization")
        if not auth.lower().startswith("bearer "):
            return None
        token = auth.split(" ", 1)[1].strip()
        if not token:
            return None
        resource = self.canonical_resource()
        with self._lock:
            return self.plane.authenticate_principal(token, resource=resource)

    def authenticate_agent(self, headers) -> Optional[str]:
        auth = _header(headers, "Authorization")
        if not auth.lower().startswith("bearer "):
            return None
        token = auth.split(" ", 1)[1].strip()
        with self._lock:
            return self.plane.authenticate_agent(token)

    def oauth_metadata(self, headers=None) -> dict:
        base = self.canonical_public_base()
        resource = self.canonical_resource()
        return {
            "resource": resource,
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(OAUTH_SUPPORTED_SCOPES),
            "resource_name": "Data Relay Link MCP Bridge",
            "resource_documentation": "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",
        }

    def as_metadata(self, headers=None) -> dict:
        base = self.canonical_public_base()
        return {
            "issuer": base,
            "authorization_endpoint": base + "/oauth/authorize",
            "token_endpoint": base + "/oauth/token",
            "registration_endpoint": base + "/oauth/register",
            "revocation_endpoint": base + "/oauth/revoke",
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
            "scopes_supported": list(OAUTH_SUPPORTED_SCOPES),
            "resource_indicators_supported": True,
            "client_id_metadata_document_supported": True,
        }

    def issue_oauth_token(self, fields: dict, headers=None) -> Optional[dict]:
        grant = str(fields.get("grant_type") or "")
        if grant == "refresh_token":
            resource = str(fields.get("resource") or "")
            return self.plane.exchange_refresh_token(
                refresh_token=str(fields.get("refresh_token") or ""),
                client_id=str(fields.get("client_id") or ""),
                resource=resource,
            )
        resource = self._require_canonical_resource(str(fields.get("resource") or ""))
        if grant == "client_credentials":
            issued = self.plane.client_credentials_token(
                str(fields.get("client_id") or ""),
                str(fields.get("client_secret") or ""),
                resource,
            )
            return issued
        if grant == "authorization_code":
            return self.plane.exchange_authorization_code(
                code=str(fields.get("code") or ""),
                verifier=str(fields.get("code_verifier") or ""),
                redirect_uri=str(fields.get("redirect_uri") or ""),
                resource=resource,
                client_id=str(fields.get("client_id") or ""),
            )
        return None

    def register_oauth_client(self, metadata: dict) -> dict:
        return self.plane.register_oauth_client(metadata, supported_scopes=OAUTH_SUPPORTED_SCOPES)

    def revoke_oauth_credential(self, token: str) -> bool:
        return self.plane.revoke_oauth_credential(token)

    def validate_origin(self, headers) -> Optional[str]:
        origin = _header(headers, "Origin")
        if not origin:
            return None
        allowed = os.environ.get("DRLINK_MCP_ALLOWED_ORIGINS") or ""
        extras = [x.strip() for x in allowed.split(",") if x.strip()]
        host = (_header(headers, "Host") or "").split(":")[0].lower()
        local_host = host in ("127.0.0.1", "localhost", "::1")
        if origin.startswith(LOCAL_ORIGINS) or origin in extras:
            return None
        # Public MCP: allow HTTPS browser hosts (Cursor/Claude/ChatGPT) and
        # reject DNS-rebinding Origins against loopback plus plaintext http.
        if not local_host and origin.startswith("https://"):
            return None
        return origin

    def www_authenticate_value(self) -> str:
        base = self.canonical_public_base()
        return (
            'Bearer realm="drlink-mcp", '
            'resource_metadata="%s/.well-known/oauth-protected-resource", '
            'scope="%s", '
            'error="invalid_token", '
            'error_description="Authentication required"'
        ) % (base, OAUTH_CONNECTION_SCOPE)

    def www_authenticate_meta(self) -> dict:
        return {WWW_AUTHENTICATE_META: [self.www_authenticate_value()]}

    def validate_headers(self, body: dict, headers) -> Optional[tuple]:
        req_id = body.get("id")
        method = str(body.get("method") or "")
        params = body.get("params") if isinstance(body.get("params"), dict) else None
        requested = _requested_protocol(body, headers)
        mcp_method = _header(headers, "Mcp-Method")

        # Classic initialize / initialized / ping may omit the 2026 _meta envelope.
        if method == "initialize":
            if mcp_method and mcp_method != method:
                return 400, _jsonrpc_error(
                    req_id,
                    HEADER_MISMATCH,
                    "Mcp-Method header does not match the request body's method",
                    {"name": "HeaderMismatch"},
                )
            # Only classic params.protocolVersion selects the handshake version.
            # Modern MCP-Protocol-Version / _meta stamps are ignored here so hosts
            # that probe initialize before discover still negotiate handshake-era.
            classic = None
            if isinstance(params, dict) and isinstance(params.get("protocolVersion"), str):
                classic = params.get("protocolVersion").strip() or None
            if _is_modern_version(classic):
                return 400, _jsonrpc_error(
                    req_id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version for initialize; use server/discover for %s"
                    % MCP_PROTOCOL_VERSION,
                    {
                        "supported": [LATEST_HANDSHAKE_VERSION],
                        "modern": [MCP_PROTOCOL_VERSION],
                        "requested": classic,
                    },
                )
            return None

        if method in ("notifications/initialized", "ping"):
            if mcp_method and mcp_method != method:
                return 400, _jsonrpc_error(
                    req_id,
                    HEADER_MISMATCH,
                    "Mcp-Method header does not match the request body's method",
                    {"name": "HeaderMismatch"},
                )
            # ping is allowed on both eras; notifications/initialized is handshake-only.
            if method == "notifications/initialized" and _is_modern_version(requested):
                return 400, _jsonrpc_error(
                    req_id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "notifications/initialized is not used on %s; protocol is stateless"
                    % MCP_PROTOCOL_VERSION,
                    {"supported": list(HANDSHAKE_PROTOCOL_VERSIONS), "requested": requested},
                )
            if requested and not (_is_handshake_version(requested) or _is_modern_version(requested)):
                return 400, _jsonrpc_error(
                    req_id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    {
                        "supported": list(HANDSHAKE_PROTOCOL_VERSIONS) + [MCP_PROTOCOL_VERSION],
                        "requested": requested,
                    },
                )
            return None

        # Handshake-era operational requests: header-based, no 2026 _meta envelope required.
        if _is_handshake_version(requested) or (
            not requested and isinstance(params, dict) and not isinstance(params.get("_meta"), dict)
        ):
            proto = _header(headers, "MCP-Protocol-Version")
            if proto and not _is_handshake_version(proto):
                return 400, _jsonrpc_error(
                    req_id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    {"supported": list(HANDSHAKE_PROTOCOL_VERSIONS), "requested": proto},
                )
            if mcp_method and mcp_method != method:
                return 400, _jsonrpc_error(
                    req_id,
                    HEADER_MISMATCH,
                    "Mcp-Method header does not match the request body's method",
                    {"name": "HeaderMismatch"},
                )
            name_key = NAME_BEARING.get(method)
            if name_key is not None:
                body_value = params.get(name_key) if isinstance(params, dict) else None
                hdr_name = _decode_mcp_header(_header(headers, "Mcp-Name"))
                if body_value is not None and hdr_name and hdr_name != body_value:
                    return 400, _jsonrpc_error(
                        req_id,
                        HEADER_MISMATCH,
                        "Mcp-Name header does not match the request body's %r parameter" % name_key,
                        {"name": "HeaderMismatch"},
                    )
            return None

        # Modern 2026-07-28 streamable-http: require _meta envelope + header parity.
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            return 400, _jsonrpc_error(
                req_id,
                INVALID_PARAMS,
                "params._meta must be an object carrying the required %r and %r envelope keys"
                % (PROTOCOL_VERSION_META, CLIENT_CAPS_META),
            )
        missing = [key for key in (PROTOCOL_VERSION_META, CLIENT_CAPS_META) if key not in meta]
        if missing:
            return 400, _jsonrpc_error(
                req_id,
                INVALID_PARAMS,
                "params._meta is missing the required envelope key(s): %s" % ", ".join(missing),
            )
        proto_meta = meta.get(PROTOCOL_VERSION_META)
        proto = _header(headers, "MCP-Protocol-Version")
        if not proto or proto != proto_meta:
            return 400, _jsonrpc_error(
                req_id,
                HEADER_MISMATCH,
                "MCP-Protocol-Version header does not match the request envelope's protocol version",
                {"name": "HeaderMismatch"},
            )
        if mcp_method != method:
            return 400, _jsonrpc_error(
                req_id,
                HEADER_MISMATCH,
                "Mcp-Method header does not match the request body's method",
                {"name": "HeaderMismatch"},
            )
        name_key = NAME_BEARING.get(method)
        if name_key is not None:
            body_value = params.get(name_key) if isinstance(params, dict) else None
            hdr_name = _decode_mcp_header(_header(headers, "Mcp-Name"))
            if body_value is not None and hdr_name != body_value:
                return 400, _jsonrpc_error(
                    req_id,
                    HEADER_MISMATCH,
                    "Mcp-Name header does not match the request body's %r parameter" % name_key,
                    {"name": "HeaderMismatch"},
                )
            if name_key == "name" and method == "tools/call" and not hdr_name:
                return 400, _jsonrpc_error(
                    req_id,
                    HEADER_MISMATCH,
                    "Header mismatch: Mcp-Name is required",
                    {"name": "HeaderMismatch"},
                )
        if not isinstance(proto_meta, str) or proto_meta != MCP_PROTOCOL_VERSION:
            return 400, _jsonrpc_error(
                req_id,
                UNSUPPORTED_PROTOCOL_VERSION,
                "Unsupported protocol version",
                {"supported": [MCP_PROTOCOL_VERSION], "requested": proto_meta},
            )
        return None

    def handle_rpc(self, body: dict, headers, principal) -> tuple[int, dict]:
        mismatch = self.validate_headers(body, headers)
        if mismatch:
            return mismatch
        req_id = body.get("id")
        method = str(body.get("method") or "")
        params = body.get("params") or {}
        if method == "initialize":
            requested = None
            if isinstance(params, dict):
                requested = params.get("protocolVersion")
            negotiated = _negotiate_handshake_version(requested if isinstance(requested, str) else None)
            if negotiated is None:
                return 400, _jsonrpc_error(
                    req_id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    {
                        "supported": list(HANDSHAKE_PROTOCOL_VERSIONS),
                        "modern": [MCP_PROTOCOL_VERSION],
                        "requested": requested,
                    },
                )
            return 200, _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}},
                    "serverInfo": _server_info(),
                    "instructions": MCP_INSTRUCTIONS,
                },
            )
        if method == "notifications/initialized":
            # JSON-RPC notification: acknowledge without a result body.
            return 202, {}
        if method == "ping":
            # Compatible empty ping result for both eras.
            if req_id is None:
                return 202, {}
            return 200, _jsonrpc_result(req_id, {"resultType": "complete"})
        if method == "server/discover":
            return 200, _jsonrpc_result(
                req_id,
                {
                    "supportedVersions": [MCP_PROTOCOL_VERSION],
                    "capabilities": {"tools": {}},
                    "ttlMs": 5000,
                    "cacheScope": "private",
                    "resultType": "complete",
                    "instructions": MCP_INSTRUCTIONS,
                },
            )
        if method == "tools/list":
            tools = [_tool_descriptor(*entry) for entry in TOOL_DEFS]
            return 200, _jsonrpc_result(
                req_id,
                {
                    "tools": tools,
                    "ttlMs": 5000,
                    "cacheScope": "private",
                    "resultType": "complete",
                },
            )
        if method == "tools/call":
            name = (params.get("name") if isinstance(params, dict) else None) or ""
            args = params.get("arguments") if isinstance(params, dict) else {}
            try:
                result = self.call_tool(principal, name, args or {})
                return 200, _jsonrpc_result(req_id, result)
            except _DispatchedJobError as exc:
                # After enqueue the command may have run: never invite a retry (D4).
                cause = exc.__cause__ or exc
                correlation_id = _log_internal_error(
                    cause, tool=name, correlation_id=exc.correlation_id, job_id=exc.job_id
                )
                return 200, _jsonrpc_error(
                    req_id, -32603, "internal error",
                    {"correlation_id": correlation_id, "job_id": exc.job_id, "retryable": False},
                )
            except _BusyError:
                # Refused before any audit row or job exists, so the caller may retry (D5).
                return 200, _jsonrpc_error(
                    req_id, -32001, "busy",
                    {"retryable": True, "retry_after_ms": BUSY_RETRY_AFTER_MS},
                )
            except ControlPlaneError as exc:
                return 200, _jsonrpc_result(req_id, _text_result("DENY: %s" % exc, is_error=True))
            except Exception as exc:
                correlation_id = _log_internal_error(exc, tool=name)
                return 200, _jsonrpc_error(
                    req_id, -32603, "internal error", {"correlation_id": correlation_id}
                )
        return 404, _jsonrpc_error(req_id, -32601, "Method not found")

    def _authorize(self, principal, endpoint: str, capability: str, operand=None) -> dict:
        decision = v24.authorize_ai_capability_v24(
            self.plane,
            identity=principal["name"],
            destination=endpoint,
            capability=capability,
            operand=operand,
        )
        if str((decision or {}).get("result") or "").upper() == "DENY":
            self._observe_expired_rules(principal, endpoint)
        return decision

    def _observe_expired_rules(self, principal, endpoint: str) -> None:
        """Best effort: attribute a denial to a lapsed Rule in the audit log, once per expiry."""
        try:
            for name, expires_at in v24.lapsed_ai_rules(self.plane, principal["name"], endpoint):
                self.plane.record_rule_expiry_observed("ai-access", name, expires_at)
        except Exception as exc:
            # Auditing the observation must never change or delay the (already fail-closed) decision.
            LOG.warning("AI rule expiry observation failed (%s)", type(exc).__name__)

    @staticmethod
    def _rule_name(decision: dict):
        winner = decision.get("winner") if decision else None
        if isinstance(winner, dict):
            return winner.get("name")
        return None

    def _call_server_full(self, principal, name: str, arguments: dict) -> dict:
        """Authenticated, operator-selected general administration on this Server.

        The execution account comes only from local service configuration.
        All process-control calls re-evaluate AI Access and job ownership;
        authentication never substitutes for command or file permission.
        """
        import drlink_mcp_full_control as full

        target = v24.SERVER_SELF_TARGET
        started = time.monotonic()
        decision = None
        operand = ""
        payload = None
        failure = "Native full-control operation denied"
        result = "DENY"
        command_tools = {"exec", "server_exec", "server_run", "server_git"}
        job_tools = {"server_job_poll", "server_job_input", "server_job_stop"}
        aliases = {"server_read_file": "read_file", "server_write_file": "write_file",
                   "server_delete_file": "delete_file"}
        try:
            argument_error = _server_argument_error(name, arguments)
            if argument_error:
                raise full.FullControlDenied(argument_error)
            owner = str(principal["id"] or "")
            runtime = self._full_control_runtime(full)
            operation = aliases.get(name, name)
            accounts = full.eligible_accounts()
            requested = arguments.get("run_as")
            if "run_as" in arguments and (not isinstance(requested, str) or not requested):
                raise full.FullControlDenied("Invalid execution account")
            grant_rule = None
            job_context = None
            if name in job_tools:
                if "run_as" in arguments:
                    raise full.FullControlDenied("Job account cannot be overridden")
                job_context = runtime.grant_context(owner, str(arguments.get("job_id") or ""))
                operand = job_context["cwd"]
                requested = job_context["account"]
                grant_rule = job_context["rule_id"]
                capability = "exec"
            elif name in command_tools:
                operand = arguments["cwd"] if "cwd" in arguments else None
                capability = "exec"
            elif operation in full.FILE_ACTIONS:
                operand = str(arguments.get("path") or "")
                capability = operation
            else:
                raise full.FullControlDenied("Unsupported full-control operation")
            def validate_operand(account_name, patterns, value):
                try:
                    account = accounts[account_name]
                    if capability == "exec":
                        full.allowed_cwd(value if value is not None else full.default_cwd(account),
                                         patterns, account)
                    elif capability in full.FILE_ACTIONS and capability != "list_processes":
                        full.allowed_path(value, patterns, account)
                    return True
                except (full.FullControlDenied, OSError, ValueError, TypeError, KeyError):
                    return False

            decision = v24.resolve_ai_execution_grant(
                self.plane, identity=principal["name"], principal_id=str(principal["id"]),
                destination=target, capability=capability, operand=operand, run_as=requested, local_accounts=accounts,
                legacy_account=full.legacy_execution_account(), legacy_rule_ids=full.legacy_execution_rule_ids(), rule_id=grant_rule,
                validate_operand=validate_operand, reader_account=full.reader_execution_account(accounts))
            if decision["action"] != "ALLOW":
                if job_context is not None:
                    runtime.revoke(owner, arguments["job_id"])
                choices = decision.get("accounts") or []
                hint = ("; choose an authorized run_as: " + ", ".join(choices)
                        if decision["reason_code"] == "AMBIGUOUS_DEFAULT" and choices else
                        "; check get_server execution_context and the reviewed AI Access Rule")
                raise full.FullControlDenied("AI Access: " + decision["reason_code"] + hint)
            account = accounts[decision["account"]]
            patterns = list(decision["patterns"])
            if capability == "exec":
                operand = operand if operand is not None else full.default_cwd(account)
                # Initial working directory authorization is not a sandbox for
                # a general shell. Full-control grants the selected account's
                # real OS authority; both fact and user are explicit in tools.
                canonical_cwd = full.allowed_cwd(operand, patterns, account)
                if name in command_tools:
                    options = dict(arguments)
                    options["cwd"] = canonical_cwd
                    options.pop("run_as", None)
                    payload = runtime.start(owner, options, patterns, git=name == "server_git",
                                            account_name=account.name, grant_rule=decision["winner"]["id"])
                elif name == "server_job_poll":
                    payload = runtime.poll(owner, arguments["job_id"],
                                           stdout_cursor=arguments.get("stdout_cursor", 0),
                                           stderr_cursor=arguments.get("stderr_cursor", 0),
                                           wait_ms=arguments.get("wait_ms", 0))
                elif name == "server_job_input":
                    payload = runtime.send(owner, arguments["job_id"], arguments.get("data", ""),
                                           eof=arguments.get("eof", False))
                else:
                    payload = runtime.stop(owner, arguments["job_id"])
            else:
                options = dict(arguments)
                options.pop("run_as", None)
                payload = full.execute_file_action(operation, options, patterns, account_name=account.name)
            result = "ALLOW"
        except full.FullControlFileNotFound:
            result = "NOT_FOUND"
            failure = "File does not exist"
        except (full.FullControlDenied, OSError, ValueError, TypeError, KeyError,
                ControlPlaneError) as exc:
            failure = str(exc)
        audit_operand = operand or ""
        if decision and decision.get("account"):
            selected = accounts[decision["account"]]
            audit_operand = "account=%s uid=%s %s" % (selected.name, selected.uid, audit_operand)
        self.plane.record_ai_activity(
            principal=principal["name"], endpoint=target, capability=name, result=result,
            rule=self._rule_name(decision), operand=audit_operand or None,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        if result != "ALLOW":
            return _text_result(result + ": " + failure, is_error=True)
        return _structured_result(payload)

    def _native_execution_context(self, principal, target: str) -> dict:
        """Expose only accounts with a complete command grant, not all local users."""
        import drlink_mcp_full_control as full
        denied = {"state": "not_authorized_or_unavailable", "command_authorized":False,
                  "note":"Command discovery only. File/process permissions are evaluated separately.",
                  "os_access_verified":False}
        try:
            accounts = full.eligible_accounts()
            def validate(account_name, patterns, value):
                try:
                    full.allowed_cwd(full.default_cwd(accounts[account_name]), patterns, accounts[account_name])
                    return True
                except (full.FullControlDenied, OSError, ValueError, KeyError):
                    return False
            def resolve(requested=None):
                return v24.resolve_ai_execution_grant(
                    self.plane, identity=principal["name"], principal_id=str(principal["id"]),
                    destination=target, capability="exec", run_as=requested, local_accounts=accounts, legacy_account=full.legacy_execution_account(), legacy_rule_ids=full.legacy_execution_rule_ids(),
                    validate_operand=validate)
            choices = []
            for name, account in accounts.items():
                grant = resolve(name)
                if grant["action"] == "ALLOW":
                    choices.append({"account": name, "uid": account.uid, "home": account.home,
                                    "default_cwd": full.allowed_cwd(full.default_cwd(account), grant["patterns"], account),
                                    "administrative": account.uid == 0,
                                    "command_rule_paths":grant["patterns"],
                                    "local_roots":list(account.roots)})
            default = resolve()
            if default["action"] != "ALLOW":
                if choices:
                    return {"state": default["reason_code"], "accounts": choices,
                            "command_authorized": True, "os_access_verified": False}
                return denied
            account = accounts[default["account"]]
            return {"state": "configured", "default_account": account.name, "uid": account.uid,
                    "default_cwd": full.allowed_cwd(full.default_cwd(account), default["patterns"], account),
                    "administrative": account.uid == 0, "accounts": choices,
                    "command_authorized": True, "os_access_verified": False}
        except (full.FullControlDenied, OSError, ValueError, TypeError, KeyError, ControlPlaneError):
            return denied

    def _call_server_self(self, principal, name: str, arguments: dict) -> dict:
        """Server-target policy is independent of enrolled Managed Host identity."""
        if (os.environ.get("DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED") == "1"
                and name not in ("get_server", "get_system_info")):
            return self._call_server_full(principal, name, arguments)
        if "run_as" in arguments:
            return _text_result("DENY: execution account selection is unavailable on the restricted Server executor", is_error=True)
        target = v24.SERVER_SELF_TARGET
        start = time.monotonic()
        local_actions = {
            "server_read_file": ("read_file", "read_file"),
            "server_write_file": ("write_file", "write_file"),
            "server_delete_file": ("delete_file", "delete_file"),
            "server_git": ("exec", "run_git"),
            "server_run": ("exec", "run_dev_test"),
        }
        canonical = "get_system_info" if name in ("get_server", "get_system_info") else (
            local_actions[name][0] if name in local_actions else None
        )
        operand = (str(arguments.get("cwd") or "")
                   if name in ("server_git", "server_run")
                   else str(arguments.get("path") or ""))
        decision = None
        reason = "Server-self MCP disabled or AI Access implicit DENY"
        result = "DENY"
        payload = None

        # A caller cannot impersonate a Server by providing a managed endpoint name.
        if os.environ.get("DRLINK_MCP_SERVER_SELF_ENABLED") == "1" and canonical:
            decision = self._authorize(principal, target, canonical, operand or None)
            if decision["action"] == "ALLOW":
                if name in ("get_server", "get_system_info"):
                    uname = os.uname()
                    if name == "get_server":
                        payload = {"target": target, "type": "server",
                                   "status": "available", "nodename": uname.nodename}
                        payload["execution_context"] = self._native_execution_context(principal, target)
                    else:
                        payload = {"sysname": uname.sysname, "nodename": uname.nodename,
                                   "release": uname.release, "machine": uname.machine}
                    result = "ALLOW"
                elif os.environ.get("DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED") != "1":
                    reason = "Server-local executor is disabled"
                elif name in ("server_git", "server_run") and not operand:
                    reason = "Restricted Server executor requires an explicit approved cwd"
                elif name in ("server_git", "server_run") and not path_allowed(
                    os.path.join(operand, ".drlink-mcp-git-scope"
                                 if name == "server_git" else ".drlink-mcp-dev-command-scope"),
                    list(decision.get("patterns") or []),
                ):
                    # For Server-local git, command-exec permission alone is
                    # insufficient: the selected worktree needs an explicit
                    # AI Access path scope just like file operations.
                    reason = "Server-local cwd is outside AI Access path scopes"
                else:
                    action = local_actions[name][1]
                    request = {"action": action}
                    if name in ("server_git", "server_run"):
                        request.update({"cwd": arguments.get("cwd"), "argv": arguments.get("argv")})
                    else:
                        request["path"] = arguments.get("path")
                        if name == "server_write_file":
                            request["content"] = arguments.get("content")
                    try:
                        payload = execute_as_unprivileged_user(request)
                        result = "ALLOW"
                    except (ExecutorDenied, OSError, ValueError, TypeError):
                        reason = "Server-local executor denied or could not complete operation"
            else:
                reason = ("AI Access path scope denied" if decision.get("path_ok") is False and decision.get("matched_rules")
                          else "AI Access implicit DENY")
        self.plane.record_ai_activity(
            principal=principal["name"],
            endpoint=target,
            capability=name,
            result=result,
            rule=self._rule_name(decision),
            operand=operand or None,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        if result != "ALLOW":
            return _text_result("DENY: " + reason, is_error=True)
        return _structured_result(payload)

    def _managed_client_id(self, endpoint: str) -> Optional[str]:
        row = self.plane.conn.execute(
            "SELECT e.client_id AS client_id FROM managed_endpoints e JOIN objects o ON o.id=e.object_id "
            "WHERE (e.client_id=? OR o.name=?) AND o.type='managed_endpoint' AND o.origin='managed' LIMIT 1",
            (endpoint, endpoint)).fetchone()
        return row["client_id"] if row else None

    def _server_job_timeout_cap(self) -> int:
        """Read the operator-owned asynchronous job cap; absent means hard maximum."""
        path = Path(self.root) / "etc/drlink/config.json"
        if not path.is_file():
            return MAX_JOB_EXECUTION_SECONDS
        try:
            from frp_server_config import load_config
            raw = load_config(path).get("managed_job_timeout_cap_seconds")
        except Exception as exc:
            raise ControlPlaneError(
                "Server job timeout configuration (managed_job_timeout_cap_seconds) is unreadable.") from exc
        if raw is None:
            return MAX_JOB_EXECUTION_SECONDS
        if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= MAX_JOB_EXECUTION_SECONDS:
            raise ControlPlaneError("managed_job_timeout_cap_seconds must be an integer from 1 to 86400.")
        return raw

    def _call_managed_job(self, principal, name: str, arguments: dict) -> dict:
        """MHJ: job_start/poll/input/stop for Managed Hosts under the existing `exec` grant.

        Owner, Managed Host and the job key are assigned here; nothing the model sends can
        replace them. Every operation is authorized again (with the original command)
        through the normal exec path, so a revoked grant fails closed.
        """
        if not isinstance(arguments, dict):
            return _text_result("DENY: arguments must be an object", is_error=True)
        if name == "job_start":
            return self._managed_job_start(principal, arguments)
        return self._managed_job_followup(principal, name, arguments)

    def _managed_job_start(self, principal, arguments: dict) -> dict:
        endpoint = str(arguments.get("endpoint") or "")
        command = arguments.get("command")
        timeout = arguments.get("execution_timeout", DEFAULT_JOB_EXECUTION_SECONDS)
        if endpoint == v24.SERVER_SELF_TARGET:
            return _text_result("DENY: job_start is for Managed Hosts; use server_exec for server:self", is_error=True)
        if not endpoint or not isinstance(command, str) or not command.strip():
            return _text_result("DENY: endpoint and a non-empty command are required", is_error=True)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= MAX_JOB_EXECUTION_SECONDS:
            return _text_result("DENY: execution_timeout must be an integer of 1..%d seconds"
                                % MAX_JOB_EXECUTION_SECONDS, is_error=True)
        try:
            self._server_job_timeout_cap()
        except ControlPlaneError as exc:
            # Decide before any quota is reserved or job queued: an invalid operator setting
            # must fail closed without leaking a reservation.
            self.plane.record_ai_activity(
                principal=principal["name"], endpoint=endpoint, capability="exec",
                result="DENY", operand="job-timeout server configuration invalid")
            return _text_result("DENY: %s" % exc, is_error=True)
        caps_result = self.call_tool(
            principal, "exec",
            {"endpoint": endpoint, "op": "job_capabilities"},
            authz_operand=command,
        )
        caps = _result_payload(caps_result)
        agent_cap = caps.get("max_execution_seconds") if isinstance(caps, dict) else None
        if (caps_result.get("isError") or isinstance(agent_cap, bool)
                or not isinstance(agent_cap, int) or not 1 <= agent_cap <= MAX_JOB_EXECUTION_SECONDS):
            return _text_result("DENY: Agent job API unsupported or timeout capability unavailable/invalid", is_error=True)
        job_id = "mhj_" + uuid.uuid4().hex
        client_id = self._managed_client_id(endpoint) or endpoint
        if not self._reserve_managed_job(job_id, principal["id"], client_id, timeout):
            return _text_result("DENY: Managed Host long-job concurrency quota reached", is_error=True)
        agent_args = {
            "endpoint": endpoint, "op": "job_start", "job_key": job_id, "owner": principal["id"],
            "host_id": client_id,
            "job_command": command, "execution_timeout": timeout,
            "agent_max_execution_seconds": agent_cap,
        }
        result = self.call_tool(principal, "exec", agent_args, authz_operand=command)
        finished = self._finish_managed_job(result, job_id)
        payload = _result_payload(finished)
        if finished.get("isError") and not (isinstance(payload, dict)
                                             and str(payload.get("result", "")).upper() in JOB_RESULT_LOST):
            self._finish_managed_reservation(job_id, "REJECTED")
        elif isinstance(payload, dict) and "state" in payload:
            self._observe_managed_job_state(job_id, payload.get("state"))
        return finished

    def _reserve_managed_job(self, job_id: str, principal_id: str, client_id: str, timeout: int) -> bool:
        """Atomically reserve server-wide host/principal capacity before dispatch."""
        now = datetime.now(timezone.utc)
        started = now.isoformat()
        expires = (now + timedelta(seconds=timeout + JOB_SWEEP_GRACE_SECONDS)).isoformat()
        conn = self.plane.conn
        # The bridge shares one sqlite connection across request threads. SQLite
        # serializes separate connections, but overlapping BEGINs on one
        # connection raise "cannot start a transaction within a transaction".
        with self._lock:
            with ConnectionWriter(conn).batch():
                conn.execute(
                    "DELETE FROM managed_job_reservations WHERE expires_at <= ? OR terminal_state IS NOT NULL",
                    (started,))
                principal_count = conn.execute(
                    "SELECT COUNT(*) FROM managed_job_reservations WHERE principal_id=? AND expires_at>? "
                    "AND terminal_state IS NULL", (principal_id, started)).fetchone()[0]
                host_count = conn.execute(
                    "SELECT COUNT(*) FROM managed_job_reservations WHERE client_id=? AND expires_at>? "
                    "AND terminal_state IS NULL", (client_id, started)).fetchone()[0]
                if (principal_count >= MAX_SERVER_ACTIVE_JOBS_PER_PRINCIPAL
                        or host_count >= MAX_SERVER_ACTIVE_JOBS_PER_HOST):
                    return False
                conn.execute(
                    "INSERT INTO managed_job_reservations(job_id,principal_id,client_id,started_at,expires_at) "
                    "VALUES(?,?,?,?,?)", (job_id, principal_id, client_id, started, expires))
        return True

    def _finish_managed_reservation(self, job_id: str, terminal_state: str) -> None:
        with self._lock:
            with ConnectionWriter(self.plane.conn).batch():
                self.plane.conn.execute(
                    "UPDATE managed_job_reservations SET terminal_state=? WHERE job_id=? AND terminal_state IS NULL",
                    (terminal_state, job_id))

    def _observe_managed_job_state(self, job_id: str, state) -> None:
        if isinstance(state, str) and state.upper() not in ("STARTING", "RUNNING"):
            self._finish_managed_reservation(job_id, state.upper())

    def _finish_managed_job(self, result: dict, job_id: str, op: str = "job_start") -> dict:
        payload = _result_payload(result)
        if result.get("isError"):
            if isinstance(payload, dict) and str(payload.get("result", "")).upper() in JOB_RESULT_LOST:
                # The Agent link dropped: the operation may or may not have happened.
                payload["job_id"] = job_id
                payload["retryable"] = op in ("job_poll", "job_stop")
                if op == "job_start":
                    payload["hint"] = ("the job may have started or may still start; call job_poll with "
                                       "this job_id and do not resubmit the command")
                return _text_result(json.dumps(payload, indent=2), is_error=True)
            return result
        if not isinstance(payload, dict) or "state" not in payload:
            # An Agent without the job API ran no command (the command is job_command only).
            return _text_result("UNSUPPORTED: this Agent does not support the Managed Host job API; "
                                "no command was run. Upgrade the Agent or use exec.", is_error=True)
        payload["job_id"] = job_id
        self._observe_managed_job_state(job_id, payload.get("state"))
        return _text_result(json.dumps(payload, indent=2))

    def _owned_managed_job(self, principal, job_id):
        if not isinstance(job_id, str) or not job_id.startswith("mhj_"):
            return None
        return self.plane.conn.execute(
            "SELECT id, principal_id, endpoint_object_id, client_id, payload_json FROM ai_jobs "
            "WHERE capability = 'exec' AND principal_id = ? "
            "AND json_extract(payload_json, '$.arguments.job_key') = ? "
            "AND json_extract(payload_json, '$.arguments.op') = 'job_start' "
            "ORDER BY created_at LIMIT 1", (principal["id"], job_id)).fetchone()

    def _managed_job_followup(self, principal, name: str, arguments: dict) -> dict:
        job_id = arguments.get("job_id")
        row = self._owned_managed_job(principal, job_id)
        if row is None:
            self.plane.record_ai_activity(principal=principal["name"], endpoint="-", capability="exec",
                                          result="DENY", operand="managed job not found")
            return _text_result("DENY: not_found", is_error=True)
        endpoint_row = self.plane.conn.execute(
            "SELECT name FROM objects WHERE id = ?", (row["endpoint_object_id"],)).fetchone()
        client = self.plane.client_for_endpoint(row["endpoint_object_id"])
        if endpoint_row is None or client is None or client["id"] != row["client_id"]:
            self.plane.record_ai_activity(principal=principal["name"], endpoint="-", capability="exec",
                                          result="DENY", operand="managed job host changed")
            return _text_result("DENY: the job's Managed Host changed or is gone", is_error=True)
        command = (json.loads(row["payload_json"]).get("arguments") or {}).get("job_command") or ""
        agent_args = {"endpoint": endpoint_row["name"], "op": name, "job_key": job_id,
                      "owner": principal["id"], "host_id": row["client_id"]}
        invalid = self._job_op_arguments(name, arguments, agent_args)
        if invalid:
            return _text_result("DENY: " + invalid, is_error=True)
        result = self.call_tool(principal, "exec", agent_args, authz_operand=command)
        if result.get("isError") and _result_text(result).startswith("DENY"):
            self._queue_job_revoke(principal, row, endpoint_row["name"], job_id)
            return result
        return self._finish_managed_job(result, job_id, name)

    @staticmethod
    def _job_op_arguments(name: str, arguments: dict, agent_args: dict) -> Optional[str]:
        if name == "job_poll":
            for key in ("stdout_cursor", "stderr_cursor", "wait_ms"):
                value = arguments.get(key, 0)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    return "%s must be a non-negative integer" % key
                agent_args[key] = value
            agent_args["wait_ms"] = min(agent_args["wait_ms"], MAX_JOB_POLL_WAIT_MS)
        elif name == "job_input":
            data = arguments.get("data_b64", "")
            if not isinstance(data, str):
                return "data_b64 must be a base64 string"
            agent_args["data_b64"] = data
            agent_args["eof"] = bool(arguments.get("eof"))
        return None

    def _queue_job_revoke(self, principal, row, endpoint_name: str, job_id: str) -> bool:
        """Authorization failed for a job that may still run: stop it without any grant."""
        correlation_id = _new_correlation_id()
        try:
            with self._lock:
                self.plane.enqueue_ai_job(
                    principal_id=principal["id"], endpoint_object_id=row["endpoint_object_id"],
                    client_id=row["client_id"], capability="exec",
                    arguments={"endpoint": endpoint_name, "op": "job_stop", "job_key": job_id,
                               "owner": principal["id"], "host_id": row["client_id"]},
                    patterns=[], timeout=10, correlation_id=correlation_id)
            self.plane.record_ai_activity(principal=principal["name"], endpoint=endpoint_name,
                                          capability="exec", result="DENY",
                                          operand="managed job revoked: stop queued",
                                          correlation_id=correlation_id)
            return True
        except Exception as exc:
            _log_internal_error(exc, tool="job_stop", correlation_id=correlation_id, job_id=job_id,
                                what="job revoke stop could not be queued")
            return False

    def _job_stop_pending_or_done(self, job_id: str) -> bool:
        rows = self.plane.conn.execute(
            "SELECT status FROM ai_jobs WHERE capability = 'exec' "
            "AND json_extract(payload_json, '$.arguments.job_key') = ? "
            "AND json_extract(payload_json, '$.arguments.op') = 'job_stop'", (job_id,)).fetchall()
        return any(row["status"] in ("queued", "running", "done") for row in rows)

    def _job_still_authorized(self, row, endpoint_name: str, command: str):
        """Return (principal, authorized) for the principal that started this job."""
        found = self.plane.conn.execute(
            "SELECT * FROM ai_principals WHERE id = ?", (row["principal_id"],)).fetchone()
        if found is None:
            return None, False
        principal = dict(found)
        if not principal.get("enabled") or principal.get("credential_status") != "active":
            return principal, False
        decision = self._authorize(principal, endpoint_name, "exec", command)
        return principal, decision["action"] == "ALLOW"

    def start_job_sweeper(self, interval: Optional[float] = None) -> Optional[threading.Thread]:
        """Run sweep_managed_jobs periodically (DRLINK_MCP_JOB_SWEEP_SECONDS, default 30, 0 = off)."""
        if interval is None:
            raw = os.environ.get("DRLINK_MCP_JOB_SWEEP_SECONDS", "").strip()
            try:
                interval = float(raw) if raw else DEFAULT_JOB_SWEEP_SECONDS
            except ValueError:
                LOG.warning("DRLINK_MCP_JOB_SWEEP_SECONDS must be a number; using %d", DEFAULT_JOB_SWEEP_SECONDS)
                interval = DEFAULT_JOB_SWEEP_SECONDS
        if interval <= 0 or (self._sweeper is not None and self._sweeper.is_alive()):
            return self._sweeper

        def _loop() -> None:
            while not self._sweep_stop.wait(interval):
                try:
                    self.sweep_managed_jobs()
                except Exception as exc:
                    _log_internal_error(exc, tool="job_stop", what="managed job sweep failed")

        self._sweeper = threading.Thread(target=_loop, daemon=True, name="drlink-mcp-job-sweeper")
        self._sweeper.start()
        return self._sweeper

    def sweep_managed_jobs(self, *, now: Optional[datetime] = None) -> int:
        """Stop unattended Managed Host jobs whose authorization no longer holds.

        Polling re-authorizes only while somebody polls. This closes the gap for a job nobody
        reads any more: a disabled principal or a revoked/changed rule stops it. Returns the
        number of grant-free stops queued; a stop already queued or done is never duplicated.
        """
        spool_sweep = getattr(self.plane, "_maybe_sweep_ai_job_result_spools", None)
        if callable(spool_sweep):
            spool_sweep()
        now = now or datetime.now(timezone.utc)
        floor = (now - timedelta(seconds=MAX_JOB_EXECUTION_SECONDS + JOB_SWEEP_GRACE_SECONDS)).strftime("%Y-%m-%d")
        rows = self.plane.conn.execute(
            "SELECT id, principal_id, endpoint_object_id, client_id, created_at, payload_json FROM ai_jobs "
            "WHERE capability = 'exec' AND json_extract(payload_json, '$.arguments.op') = 'job_start' "
            "AND substr(created_at, 1, 10) >= ? ORDER BY created_at", (floor,)).fetchall()
        queued = 0
        for row in rows:
            arguments = json.loads(row["payload_json"]).get("arguments") or {}
            job_id = arguments.get("job_key")
            if not job_id or self._job_stop_pending_or_done(job_id):
                continue
            reservation = self.plane.conn.execute(
                "SELECT terminal_state FROM managed_job_reservations WHERE job_id=?", (job_id,)
            ).fetchone()
            if reservation is None or reservation["terminal_state"] is not None:
                continue
            try:
                started = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
            except ValueError:
                # A malformed timestamp cannot prove that the job is expired.
                # Re-authorize it now; skipping it could leave revoked work running.
                started = None
            if started is not None and started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            window = int(arguments.get("execution_timeout") or DEFAULT_JOB_EXECUTION_SECONDS) + JOB_SWEEP_GRACE_SECONDS
            if started is not None and (now - started).total_seconds() > window:
                continue  # past its execution deadline and retention: the Agent reaped it
            endpoint = self.plane.conn.execute(
                "SELECT name FROM objects WHERE id = ?", (row["endpoint_object_id"],)).fetchone()
            if endpoint is None:
                continue
            principal, authorized = self._job_still_authorized(
                row, endpoint["name"], arguments.get("job_command") or "")
            if authorized:
                # Reconcile terminal state even when the caller has stopped
                # polling. Start both cursors at the Agent's spool ceiling so
                # this bookkeeping read cannot consume or duplicate user output.
                # The request is non-blocking and still revalidates the job's
                # owner, host, and grant through the normal follow-up path.
                try:
                    self._managed_job_followup(principal, "job_poll", {
                        "job_id": job_id,
                        "stdout_cursor": 1024 * 1024,
                        "stderr_cursor": 1024 * 1024,
                        "wait_ms": 0,
                    })
                except Exception as exc:
                    _log_internal_error(exc, tool="job_poll", job_id=job_id,
                                        what="managed job state observation failed")
                continue
            if principal is None:
                principal = {"id": row["principal_id"], "name": "-"}
            if self._queue_job_revoke(principal, row, endpoint["name"], job_id):
                queued += 1
        return queued

    def call_tool(self, principal, name: str, arguments: dict, *, authz_operand: Optional[str] = None) -> dict:
        if name in MANAGED_JOB_TOOLS and authz_operand is None:
            return self._call_managed_job(principal, name, arguments)
        if name == "exec" and authz_operand is None and isinstance(arguments, dict):
            forged = sorted(INTERNAL_EXEC_ARGUMENTS.intersection(arguments))
            if forged:
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=str(arguments.get("endpoint") or "-"),
                    capability="exec", result="DENY",
                    operand="internal job arguments refused: %s" % ",".join(forged))
                return _text_result(
                    "DENY: exec does not accept internal job arguments (%s); use job_start, job_poll, "
                    "job_input or job_stop" % ",".join(forged), is_error=True)
        if name in SERVER_TOOLS:
            return self._call_server_self(principal, name, arguments)
        if name not in AI_CAPABILITIES:
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=str(arguments.get("endpoint") or "-"),
                capability=name,
                result="DENY",
                operand="unknown capability",
            )
            return _text_result("DENY: unknown capability", is_error=True)
        if name == "list_hosts":
            hosts = []
            decision = None
            for obj in self.plane.list_objects():
                if obj["type"] != "managed_endpoint":
                    continue
                allowed = False
                for cap in ("list_hosts", "get_host", "get_system_info"):
                    decision = self._authorize(principal, obj["name"], cap)
                    if decision["action"] == "ALLOW":
                        allowed = True
                        break
                if allowed:
                    client = None
                    if obj.get("client_id"):
                        client = self.plane.conn.execute(
                            "SELECT * FROM clients WHERE id = ?", (obj["client_id"],)
                        ).fetchone()
                    hosts.append(
                        {
                            "name": obj["name"],
                            "status": obj.get("status"),
                            "client_id": obj.get("client_id"),
                            "connectivity": self.plane.managed_host_connectivity(client),
                            "ai_executor": self.plane.ai_executor_status(client),
                        }
                    )
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint="*",
                capability="list_hosts",
                result="ALLOW" if hosts else "DENY",
                rule=self._rule_name(decision),
            )
            return _structured_result({"hosts": hosts}, text=json.dumps(hosts, indent=2))
        endpoint = str(arguments.get("endpoint") or arguments.get("host") or "")
        if endpoint == v24.SERVER_SELF_TARGET:
            return self._call_server_self(principal, name, arguments)
        if "run_as" in arguments or "cwd" in arguments:
            return _text_result("DENY: run_as and cwd selection are supported for server:self only; Managed Hosts use existing Agent execution", is_error=True)
        if not endpoint:
            raise ControlPlaneError("endpoint is required")
        operand = arguments.get("path") or arguments.get("command") or arguments.get("operand")
        if authz_operand is not None:
            # Job operations authorize the original command (server-held), while the
            # Agent payload carries it only as job_command.
            operand = authz_operand
        start = time.monotonic()
        # list_hosts exposes the immutable Client ID as well as the endpoint
        # name. Resolve an exact ID to exactly one Managed Host before the
        # existing canonical policy evaluation. Never use a prefix, name
        # collision or this alias to confer Server-self access.
        requested_endpoint = endpoint
        id_rows = self.plane.conn.execute(
            "SELECT o.id, o.name, e.client_id FROM managed_endpoints e "
            "JOIN objects o ON o.id=e.object_id WHERE e.client_id=? "
            "AND o.type='managed_endpoint' AND o.origin='managed'", (endpoint,)
        ).fetchall()
        resolved_id = None
        if id_rows:
            named = self.plane.get_object(endpoint)
            if (len(id_rows) != 1 or id_rows[0]["name"] == v24.SERVER_SELF_TARGET
                    or (named is not None and named["id"] != id_rows[0]["id"])):
                self.plane.record_ai_activity(principal=principal["name"], endpoint=requested_endpoint,
                    capability=name, result="DENY", operand=operand)
                return _text_result("DENY\nReason: ambiguous endpoint selector", is_error=True)
            resolved_id = id_rows[0]["id"]
            endpoint = id_rows[0]["name"]
        decision = self._authorize(principal, endpoint, name, operand)
        if resolved_id is not None and (decision.get("endpoint_row") is None
                or decision["endpoint_row"]["id"] != resolved_id):
            self.plane.record_ai_activity(principal=principal["name"], endpoint=requested_endpoint,
                capability=name, result="DENY", operand=operand)
            return _text_result("DENY\nReason: endpoint changed during authorization", is_error=True)
        if decision["action"] != "ALLOW":
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="DENY",
                rule=self._rule_name(decision),
                operand=operand,
                duration_ms=int((time.monotonic() - start) * 1000),
            )
            return _text_result("DENY\nReason: %s" % decision["reason"], is_error=True)
        if name == "exec" and arguments.get("op") == "job_start":
            requested = arguments.get("execution_timeout", DEFAULT_JOB_EXECUTION_SECONDS)
            try:
                server_cap = self._server_job_timeout_cap()
            except ControlPlaneError as exc:
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=endpoint, capability=name,
                    result="DENY", rule=self._rule_name(decision),
                    operand="job-timeout server configuration invalid",
                    duration_ms=int((time.monotonic() - start) * 1000))
                return _text_result("DENY: %s" % exc, is_error=True)
            rule_cap = (decision.get("winner") or {}).get("job_timeout_seconds")
            agent_cap = arguments.get("agent_max_execution_seconds")
            if any(isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_JOB_EXECUTION_SECONDS
                   for value in (requested, agent_cap)):
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=endpoint, capability=name,
                    result="DENY", rule=self._rule_name(decision),
                    operand="job-timeout arguments invalid",
                    duration_ms=int((time.monotonic() - start) * 1000))
                return _text_result("DENY: job timeout arguments are invalid", is_error=True)
            configured = [("server", server_cap), ("agent", agent_cap)]
            if rule_cap is not None:
                configured.append(("rule", rule_cap))
            effective = min(value for _source, value in configured)
            if requested > effective:
                sources = ",".join(source for source, value in configured if value == effective)
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=endpoint, capability=name,
                    result="DENY", rule=self._rule_name(decision),
                    operand="job-timeout requested=%s effective_cap=%s cap_source=%s" %
                            (requested, effective, sources),
                    duration_ms=int((time.monotonic() - start) * 1000),
                )
                return _text_result(
                    "DENY: execution_timeout %d exceeds effective cap %d seconds (source: %s)" %
                    (requested, effective, sources), is_error=True)
        ep = decision.get("endpoint_row")
        if ep is None:
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="UNAVAILABLE",
                rule=self._rule_name(decision),
                operand=operand,
            )
            return _text_result("Authorization: ALLOW\nDelivery: endpoint unavailable", is_error=True)
        if ep["status"] == "orphaned":
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="UNAVAILABLE",
                rule=self._rule_name(decision),
                operand=operand,
            )
            return _text_result("Authorization: ALLOW\nDelivery: endpoint unavailable (orphaned)", is_error=True)
        client = self.plane.client_for_endpoint(ep["id"])
        if (client is None or (resolved_id is not None and client["id"] != requested_endpoint)
                or not self.plane.client_effectively_connected(client)):
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="UNAVAILABLE",
                rule=self._rule_name(decision),
                operand=operand,
            )
            return _text_result("Authorization: ALLOW\nDelivery: endpoint unavailable", is_error=True)
        if name == "get_host":
            view = {
                "name": ep["name"],
                "status": ep["status"],
                "type": ep["type"],
                "origin": ep["origin"],
            }
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="ALLOW",
                rule=self._rule_name(decision),
                duration_ms=int((time.monotonic() - start) * 1000),
            )
            return _structured_result(view, text=json.dumps(view, indent=2))
        patterns = list(decision.get("patterns") or [])
        if decision.get("winner") and not patterns:
            patterns = list(decision["winner"].get("paths") or [])
        timeout = decision.get("exec_timeout") or 30
        # Budget (AUD-21 D5): taken after authorization and availability, before the
        # intent row; held until the completion audit has been attempted.
        with self._dispatch_slot(name):
            # Intent first (AUD-21 D4): if this row cannot be written the call fails
            # closed here, before anything is enqueued.
            correlation_id = _new_correlation_id()
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="DISPATCHING",
                rule=self._rule_name(decision),
                operand=operand,
                correlation_id=correlation_id,
            )
            job_id, payload = self._dispatch_endpoint(
                principal=principal,
                client_id=client["id"],
                endpoint_object_id=ep["id"],
                capability=name,
                arguments=arguments,
                patterns=patterns,
                timeout=int(timeout),
                correlation_id=correlation_id,
                authz_valid_until=v24.ai_authorization_valid_until(self.plane, decision),
                authz_context={
                    "operand": operand,
                    "references": v24.ai_authorization_references(self.plane, decision),
                },
            )
            duration_ms = int((time.monotonic() - start) * 1000)
            op_result = payload.get("result") or "ALLOW"
            audit_failed = False
            try:
                self.plane.record_ai_activity(
                    principal=principal["name"],
                    endpoint=endpoint,
                    capability=name,
                    result=op_result,
                    rule=self._rule_name(decision),
                    operand=operand,
                    duration_ms=duration_ms,
                    correlation_id=correlation_id,
                )
            except Exception as exc:
                # The command has run: a failed completion write never replaces its result.
                _log_internal_error(exc, tool=name, correlation_id=correlation_id, job_id=job_id,
                                    what="completion audit write failed")
                audit_failed = True
        safe = dict(payload)
        if audit_failed:
            safe.update({"audit_status": "failed", "job_id": job_id, "retryable": False})
        if name not in ("read_file", "download_file"):
            safe.pop("content_b64", None)
        is_error = op_result not in ("ALLOW",)
        # Prefer structuredContent for coherent object payloads; never embed secrets.
        if name in ("get_system_info", "list_processes", "read_file", "download_file") and not is_error:
            return _structured_result(safe, text=json.dumps(safe, indent=2), is_error=is_error)
        return _text_result(json.dumps(safe, indent=2), is_error=is_error)

    def _dispatch_endpoint(self, *, principal, client_id, endpoint_object_id, capability, arguments,
                           patterns, timeout, correlation_id, authz_valid_until=None,
                           authz_context=None):
        """Dispatch through the client AI agent job path; return ``(job_id, payload)``."""
        with self._lock:
            job_id = self.plane.enqueue_ai_job(
                principal_id=principal["id"],
                endpoint_object_id=endpoint_object_id,
                client_id=client_id,
                capability=capability,
                arguments=arguments,
                patterns=patterns,
                timeout=timeout,
                correlation_id=correlation_id,
                authz_valid_until=authz_valid_until,
                authz_context=authz_context,
            )
        try:
            return job_id, self._await_job_result(job_id, client_id, capability, arguments,
                                                  patterns, timeout)
        except Exception as exc:
            raise _DispatchedJobError(job_id, correlation_id) from exc

    def _await_job_result(self, job_id, client_id, capability, arguments, patterns, timeout):
        """Wait for the Agent's result of an enqueued job (or time it out)."""
        if client_id in self._agents:
            wait_for = max(2.0, float(timeout) + 2.0)
        else:
            wait_for = max(2.0, float(timeout) + 5.0)
            # Hermetic tests without in-process agents: keep a bounded wait so
            # real mgmt/bearer workers can claim, without a 30s+ hang on TIMEOUT.
            if os.environ.get("DRLINK_TEST_ROOT") and os.environ.get("DRLINK_AI_TEST_LOCAL_EXEC") != "1":
                wait_for = min(wait_for, 5.0)
        deadline = time.monotonic() + wait_for
        watcher = get_watcher(self.plane.db_file)
        # Wake only for THIS job reaching a terminal status, not for every
        # commit in the Control DB (a herd of waits made 30 calls take seconds).
        if isinstance(watcher, DbChangeWatcher):
            sub = watcher.subscribe(
                "job", job_id, native_signal_factory=self._dispatch_admission.new_signal,
            )
        else:
            # Keep the public watcher seam compatible with lightweight observers
            # that implement the original two-argument subscribe contract.
            sub = watcher.subscribe("job", job_id)
        try:
            while time.monotonic() < deadline:
                # Clear the signal BEFORE looking, so a completion that commits
                # between the look and the wait is never missed (AUD-21 step 2, D3).
                sub.clear()
                with self._lock:
                    if job_id in self._job_results:
                        return self._job_results.pop(job_id)
                job = self.plane.get_ai_job(job_id)
                if job and job.get("status") == "done":
                    with self._lock:
                        if job_id in self._job_results:
                            return self._job_results.pop(job_id)
                    consumed = self.plane.consume_ai_job_result(job_id)
                    if consumed is not None:
                        return consumed
                if job and job.get("status") in (
                    "timeout",
                    "cancelled",
                    "expired",
                    "recovery_required",
                ):
                    result = (job.get("result") or {}) if isinstance(job.get("result"), dict) else {}
                    return {
                        "result": str(job.get("status") or "TIMEOUT").upper(),
                        "error": result.get("error") or "agent did not complete the job",
                    }
                remaining = deadline - time.monotonic()
                if watcher.ready:
                    # Wake on the completion commit; the bounded wait is the fallback
                    # that rereads the database if a signal is ever missed.
                    sub.wait(max(0.0, min(remaining, RESULT_WAIT_FALLBACK_SECONDS)))
                else:
                    # No change feed (in-memory or missing database): keep the short poll.
                    time.sleep(min(0.05, max(0.0, remaining)))
        finally:
            sub.close()
        with self._lock:
            if job_id in self._job_results:
                return self._job_results.pop(job_id)
        job = self.plane.get_ai_job(job_id)
        if job and job.get("status") == "done":
            consumed = self.plane.consume_ai_job_result(job_id)
            if consumed is not None:
                return consumed
        # Unmistakable hermetic-test seam only. Production service config must
        # never set both DRLINK_AI_TEST_LOCAL_EXEC=1 and DRLINK_TEST_ROOT.
        if os.environ.get("DRLINK_AI_TEST_LOCAL_EXEC") == "1" and os.environ.get("DRLINK_TEST_ROOT"):
            try:
                claimed = self.plane.claim_ai_jobs(client_id, limit=64)
            except ControlPlaneError:
                claimed = []
            match = next((item for item in claimed if item.get("id") == job_id), None)
            if match is None:
                self.plane.terminalize_ai_job(job_id, "timeout")
                return {"result": "TIMEOUT", "error": "agent did not complete the job"}
            try:
                payload = execute_local(capability, arguments, patterns=patterns, timeout=timeout)
            except ControlPlaneError as exc:
                payload = {"result": "DENY", "error": str(exc)}
            with self._lock:
                self._job_results[job_id] = payload
                try:
                    self.plane.complete_ai_job(
                        job_id,
                        client_id,
                        payload,
                        claim_token=match.get("claim_token"),
                        attempt_id=match.get("attempt_id"),
                    )
                except ControlPlaneError:
                    pass
            return payload
        self.plane.terminalize_ai_job(job_id, "timeout")
        return {"result": "TIMEOUT", "error": "agent did not complete the job"}


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    # Python's default of 5 resets bursts of simultaneous connects (AUD-21).
    request_queue_size = 128
    allow_reuse_address = True

    def get_request(self):
        native_accept = getattr(self, "_drlink_native_accept", None)
        if native_accept is None:
            return super().get_request()
        fd = native_accept(self.socket.fileno())
        if fd is None:
            return super().get_request()
        request = socket.socket(fileno=fd)
        try:
            client_address = request.getpeername()
            if self.timeout is not None:
                request.settimeout(self.timeout)
            return request, client_address
        except BaseException:
            request.close()
            raise


def make_handler(bridge: MCPBridge):
    def _scoped(method):
        """Run one HTTP request on its own pooled SQLite connection (AUD-21)."""

        @functools.wraps(method)
        def wrapper(self, *args, **kwargs):
            scope = getattr(bridge.plane, "request_scope", None)
            with (scope() if scope is not None else contextlib.nullcontext()):
                return method(self, *args, **kwargs)

        return wrapper

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def end_headers(self):
            # Name the worker so operators and tests can tell which process answered.
            if getattr(bridge, "worker_count", 1) > 1:
                self.send_header("X-DRLink-Worker", str(bridge.worker_index))
            super().end_headers()

        def _send(self, code, payload, extra_headers=None, raw=None):
            if raw is None:
                raw = b"" if payload == {} and code == 202 else json.dumps(payload).encode("utf-8")
            self.send_response(code)
            if raw:
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
            else:
                self.send_header("Content-Length", "0")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if raw:
                write_mcp_response(self.wfile, raw)

        def _public_cors(self):
            # Public metadata may be read cross-origin; credentials are never included.
            return {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
                "Access-Control-Max-Age": "600",
            }

        def _client_addr(self):
            try:
                return self.client_address[0]
            except Exception:
                return "unknown"

        def _trusted_oauth_source(self) -> str:
            return trusted_oauth_source(self._client_addr(), self.headers)

        def _rate_limited(
            self, bucket: str, *, limit: int = 60, window_s: int = 60, source: Optional[str] = None
        ) -> bool:
            if source is None:
                source = public_rate_source(self._client_addr(), self.headers)
            key = "%s:%s" % (bucket, source)
            shared = getattr(bridge, "_shared_rate", None)
            if shared is not None:
                try:
                    return shared.limited(key, limit=limit, window_s=window_s)
                except Exception:
                    logging.getLogger(__name__).warning(
                        "shared rate limiter unavailable; this worker counts on its own")
            now = time.time()
            with bridge._lock:
                hits = getattr(bridge, "_rate_hits", None)
                if hits is None:
                    bridge._rate_hits = {}
                    hits = bridge._rate_hits
                window = hits.get(key)
                if not window or now - window[0] >= window_s:
                    hits[key] = [now, 1]
                    return False
                window[1] += 1
                return window[1] > limit

        def _origin_denied(self):
            bad = bridge.validate_origin(self.headers)
            if bad:
                self._send(403, {"error": "invalid origin"})
                return True
            return False

        def _www_auth(self):
            return bridge.www_authenticate_value()

        @_scoped
        def do_GET(self):
            if self._origin_denied():
                return
            parsed = urlparse(self.path)
            if parsed.path in ("/healthz", "/health"):
                st = bridge.plane.status()
                mcp = "Healthy" if st.get("mcp_configured") else "Not configured"
                self._send(200, {"status": mcp, "revision": st["revision"]})
                return
            if parsed.path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
            ):
                self._send(200, bridge.oauth_metadata(self.headers), extra_headers=self._public_cors())
                return
            if parsed.path == "/.well-known/oauth-authorization-server":
                self._send(200, bridge.as_metadata(self.headers), extra_headers=self._public_cors())
                return
            if parsed.path == "/oauth/authorize":
                source = self._trusted_oauth_source()
                if not source:
                    self._send(
                        503,
                        {
                            "error": "temporarily_unavailable",
                            "error_description": "authorization source unavailable",
                        },
                    )
                    return
                if self._rate_limited(
                    "authorize",
                    limit=OAUTH_AUTHORIZE_RATE_LIMIT,
                    window_s=OAUTH_AUTHORIZE_RATE_WINDOW_S,
                    source=source,
                ):
                    self._send(
                        429,
                        {
                            "error": "temporarily_unavailable",
                            "error_description": "authorization rate limit exceeded; retry later",
                        },
                    )
                    return
                qs = parse_qs(parsed.query)
                fields = {k: (v[0] if v else "") for k, v in qs.items()}
                requested_scopes = tuple(x for x in str(fields.get("scope") or " ".join(OAUTH_SUPPORTED_SCOPES)).split() if x)
                if OAUTH_PRIMARY_SCOPE not in requested_scopes or any(x not in OAUTH_SUPPORTED_SCOPES for x in requested_scopes):
                    self._send(400, {"error": "invalid_scope", "error_description": "supported scopes: %s" % " ".join(OAUTH_SUPPORTED_SCOPES)})
                    return
                if str(fields.get("code_challenge_method") or "S256") != "S256":
                    self._send(400, {"error": "invalid_request", "error_description": "code_challenge_method must be S256"})
                    return
                try:
                    resource = bridge._require_canonical_resource(str(fields.get("resource") or ""))
                    pending = bridge.plane.create_oauth_pending(
                        client_id=str(fields.get("client_id") or ""),
                        redirect_uri=str(fields.get("redirect_uri") or ""),
                        code_challenge=str(fields.get("code_challenge") or ""),
                        resource=resource,
                        state=str(fields.get("state") or ""),
                        source=source,
                        scope=" ".join(requested_scopes),
                    )
                except OAuthPendingCapacityError as exc:
                    self._send(
                        503,
                        {"error": exc.oauth_error, "error_description": str(exc)},
                    )
                    return
                except OAuthScopeError as exc:
                    self._send(400, {"error": exc.oauth_error, "error_description": str(exc)})
                    return
                except ControlPlaneError as exc:
                    self._send(400, {"error": "invalid_request", "error_description": str(exc)})
                    return
                auto = os.environ.get("DRLINK_OAUTH_AUTO_APPROVE") == "1" and bridge.listen_host in (
                    "127.0.0.1",
                    "localhost",
                    "::1",
                )
                if auto and not pending.get("unbound"):
                    try:
                        approved = bridge.plane.approve_oauth_pending(
                            pending["id"], retain_for_browser=False
                        )
                    except ControlPlaneError as exc:
                        self._send(400, {"error": "access_denied", "error_description": str(exc)})
                        return
                    loc = approved["redirect_uri"]
                    sep = "&" if "?" in loc else "?"
                    query = {"code": approved["code"], "iss": bridge.canonical_public_base()}
                    if approved.get("state"):
                        query["state"] = approved["state"]
                    loc = "%s%s%s" % (loc, sep, urlencode(query))
                    try:
                        loc = safe_redirect_location(loc)
                    except ValueError:
                        self._send(400, {"error": "invalid_request", "error_description": "invalid redirect_uri"})
                        return
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                hint = oauth_operator_approval_command(
                    bridge.plane, pending["id"], unbound=bool(pending.get("unbound")))
                continue_path = "/oauth/continue?%s" % urlencode({"t": pending["completion_token"]})
                page = oauth_pending_approval_page(pending["id"], hint, continue_path)
                raw = page.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/oauth/continue":
                qs = parse_qs(parsed.query)
                token = (qs.get("t") or [""])[0]
                try:
                    result = bridge.plane.complete_oauth_pending_browser(token)
                except ControlPlaneError as exc:
                    self._send(400, {"error": "invalid_request", "error_description": str(exc)})
                    return
                status = result.get("status")
                if status == "pending":
                    continue_path = "/oauth/continue?%s" % urlencode({"t": token})
                    pending_id = str(result.get("id") or "").strip()
                    approval_hint = oauth_operator_approval_command(
                        bridge.plane, pending_id, unbound=bool(result.get("unbound", True)))
                    page = oauth_pending_approval_page(pending_id, approval_hint, continue_path)
                    raw = page.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                loc = str(result.get("redirect_uri") or "")
                if not loc:
                    self._send(400, {"error": "invalid_request", "error_description": "missing redirect_uri"})
                    return
                sep = "&" if "?" in loc else "?"
                if status == "denied":
                    query = {
                        "error": result.get("error") or "access_denied",
                        "error_description": result.get("error_description") or "denied",
                        "iss": bridge.canonical_public_base(),
                    }
                    if result.get("state"):
                        query["state"] = result["state"]
                elif status == "approved":
                    query = {"code": result["code"], "iss": bridge.canonical_public_base()}
                    if result.get("state"):
                        query["state"] = result["state"]
                else:
                    self._send(400, {"error": "invalid_request", "error_description": "unexpected status"})
                    return
                loc = "%s%s%s" % (loc, sep, urlencode(query))
                try:
                    loc = safe_redirect_location(loc)
                except ValueError:
                    self._send(400, {"error": "invalid_request", "error_description": "invalid redirect_uri"})
                    return
                self.send_response(302)
                self.send_header("Location", loc)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send(404, {"error": "not found"})

        @_scoped
        def do_DELETE(self):
            # 2026-07-28 removed protocol-level sessions; DELETE is not a session
            # terminator. Answer 405 so official SDKs fail closed rather than hang.
            self.send_response(405)
            self.send_header("Allow", "GET, POST")
            self.send_header("Content-Length", "0")
            self.end_headers()

        @_scoped
        def do_OPTIONS(self):
            parsed = urlparse(self.path)
            if parsed.path.startswith("/.well-known/") or parsed.path.startswith("/oauth/") or parsed.path in (
                "/register",
                "/mcp",
            ):
                self._send(204, {}, extra_headers=self._public_cors())
                return
            self.send_response(204)
            self.send_header("Allow", "GET, POST")
            self.send_header("Content-Length", "0")
            self.end_headers()

        @_scoped
        def do_POST(self):
            if self._origin_denied():
                return
            parsed = urlparse(self.path)
            # Agent claim/complete polls ~20Hz per Managed Host. Those POSTs must
            # not share the public 120/min budget with MCP clients, or official
            # SDK sessions 429 within a few seconds of bridge start.
            if not parsed.path.startswith("/agent/v1/") and self._rate_limited(
                "post", limit=120, window_s=60
            ):
                self._send(429, {"error": "rate_limited"})
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > 2_000_000:
                self._send(413, _jsonrpc_error(None, -32700, "payload too large"))
                return
            raw = read_mcp_request_body(self.rfile, length) if length else b"{}"
            if parsed.path in ("/oauth/register", "/register"):
                if self._rate_limited("register", limit=20, window_s=60):
                    self._send(429, {"error": "rate_limited"})
                    return
                try:
                    meta = json.loads(raw.decode("utf-8") or "{}")
                except Exception:
                    self._send(400, {"error": "invalid_client_metadata"})
                    return
                try:
                    with bridge._lock:
                        registered = bridge.register_oauth_client(meta if isinstance(meta, dict) else {})
                except ControlPlaneError as exc:
                    self._send(400, {"error": "invalid_client_metadata", "error_description": str(exc)})
                    return
                self._send(201, registered, extra_headers=self._public_cors())
                return
            if parsed.path == "/oauth/revoke":
                fields = {}
                if self.headers.get("Content-Type", "").startswith("application/json"):
                    try:
                        fields = json.loads(raw.decode("utf-8") or "{}")
                    except Exception:
                        fields = {}
                else:
                    qs = parse_qs(raw.decode("utf-8"))
                    fields = {k: (v[0] if v else "") for k, v in qs.items()}
                token = str(fields.get("token") or "")
                with bridge._lock:
                    bridge.revoke_oauth_credential(token)
                # RFC 7009: always return 200 whether or not the token existed.
                self._send(200, {}, extra_headers=self._public_cors())
                return
            if parsed.path == "/oauth/token":
                if self._rate_limited("token", limit=60, window_s=60):
                    self._send(429, {"error": "rate_limited"})
                    return
                fields = {}
                if self.headers.get("Content-Type", "").startswith("application/json"):
                    try:
                        fields = json.loads(raw.decode("utf-8") or "{}")
                    except Exception:
                        self._send(400, {"error": "invalid_request"})
                        return
                else:
                    qs = parse_qs(raw.decode("utf-8"))
                    fields = {k: (v[0] if v else "") for k, v in qs.items()}
                auth = _header(self.headers, "Authorization")
                if auth.lower().startswith("basic "):
                    import base64

                    try:
                        decoded = base64.b64decode(auth.split(" ", 1)[1]).decode("utf-8")
                        cid, secret = decoded.split(":", 1)
                        fields.setdefault("client_id", cid)
                        fields.setdefault("client_secret", secret)
                    except (binascii.Error, UnicodeError, ValueError):
                        # Malformed Basic credentials cannot identify a client.
                        # Reject them without echoing or logging credential data.
                        self._send(
                            401,
                            {"error": "invalid_client"},
                            extra_headers={"WWW-Authenticate": self._www_auth(), **self._public_cors()},
                        )
                        return
                try:
                    issued = bridge.issue_oauth_token(fields, self.headers)
                except ControlPlaneError as exc:
                    self._send(400, {"error": "invalid_request", "error_description": str(exc)})
                    return
                if issued is None:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", self._www_auth())
                    body = json.dumps({"error": "invalid_client"}).encode("utf-8")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    for k, v in self._public_cors().items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send(200, issued, extra_headers=self._public_cors())
                return
            if parsed.path in ("/agent/v1/claim", "/agent/v1/complete"):
                client_id = bridge.authenticate_agent(self.headers)
                if client_id is None:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Bearer realm="drlink-agent"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                try:
                    body = json.loads(raw.decode("utf-8") or "{}")
                except Exception:
                    self._send(400, {"error": "parse error"})
                    return
                try:
                    if parsed.path.endswith("/claim"):
                        limit = int(body.get("limit") or 4)
                        wait_ms = clamp_claim_wait_ms(body.get("wait_ms"))
                        if wait_ms:
                            # Held claim (AUD-21 step 2): answer the moment a job is
                            # queued for this host. It must not hold the Bridge lock
                            # while it waits.
                            jobs = bridge.plane.claim_ai_jobs_held(client_id, limit, wait_ms)
                        else:
                            with bridge._lock:
                                jobs = bridge.plane.claim_ai_jobs(client_id, limit)
                        self._send(200, {"jobs": jobs})
                        return
                    full = body.get("result") or {}
                    with bridge._lock:
                        bridge._job_results[str(body.get("id") or "")] = full
                        bridge.plane.complete_ai_job(
                            str(body.get("id") or ""),
                            client_id,
                            full,
                            claim_token=body.get("claim_token"),
                            attempt_id=body.get("attempt_id"),
                        )
                    self._send(200, {"ok": True})
                    return
                except ControlPlaneError as exc:
                    self._send(403, {"error": str(exc)})
                    return
            if parsed.path != "/mcp":
                self._send(404, {"error": "not found"})
                return
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send(400, _jsonrpc_error(None, -32700, "parse error"))
                return
            principal = bridge.authenticate(self.headers)
            if principal is None:
                if self._rate_limited("authfail", limit=30, window_s=60):
                    self._send(429, {"error": "rate_limited"})
                    return
                err = _jsonrpc_error(body.get("id"), -32001, "unauthorized")
                err["error"]["data"] = {"_meta": bridge.www_authenticate_meta()}
                err["_meta"] = bridge.www_authenticate_meta()
                payload = json.dumps(err).encode("utf-8")
                self.send_response(401)
                self.send_header("WWW-Authenticate", self._www_auth())
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            code, result = bridge.handle_rpc(body, self.headers, principal)
            extra = {}
            if code == 200:
                extra["Cache-Control"] = "no-store"
            self._send(code, result, extra_headers=extra)

    return Handler


class _ReusePortServer(ThreadingHTTPServer):
    """Lets several worker processes listen on one port; the kernel spreads new connections."""

    allow_reuse_port = True


def _clamp_workers(value) -> int:
    try:
        count = int(value)
    except (TypeError, ValueError):
        count = 1
    return max(1, min(count, MAX_WORKERS))


def _worker_memory_limit_bytes() -> int:
    """Conservative memory ceiling of this process, not the cgroup mount root.

    Resolve /proc/self/cgroup membership through /proc/self/mountinfo, accounting
    for bind-mounted subtrees and nested parent limits on cgroup v2 and v1.
    Missing membership/mount evidence fails closed for opt-in auto tuning.
    """
    try:
        memory_kib = next(
            int(line.split()[1])
            for line in Path("/proc/meminfo").read_text().splitlines()
            if line.startswith("MemTotal:")
        )
        host_limit = memory_kib * 1024
        memberships = {}
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            hierarchy, controllers, path = line.split(":", 2)
            if not path.startswith("/") or any(x in (".", "..") for x in path.split("/")):
                continue
            if hierarchy == "0" and not controllers:
                memberships["cgroup2"] = path
            if "memory" in controllers.split(","):
                memberships["cgroup"] = path
        if not memberships:
            return 0
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    except (OSError, ValueError, IndexError, StopIteration):
        return 0

    def unescape(value):
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)

    limits = [host_limit]
    resolved = False
    for line in mounts:
        if " - " not in line:
            continue
        pre, post = line.split(" - ", 1)
        fields, options = pre.split(), post.split()
        if len(fields) < 5 or len(options) < 3:
            continue
        fs_type = options[0]
        if fs_type not in memberships:
            continue
        if fs_type == "cgroup" and "memory" not in options[2].split(","):
            continue
        mount_root = unescape(fields[3])
        mount_point = unescape(fields[4])
        member = memberships[fs_type]
        root_parts = tuple(part for part in mount_root.split("/") if part)
        member_parts = tuple(part for part in member.split("/") if part)
        if any(part in (".", "..") for part in root_parts) or member_parts[:len(root_parts)] != root_parts:
            continue
        base = Path(mount_point)
        current = base.joinpath(*member_parts[len(root_parts):])
        name = "memory.max" if fs_type == "cgroup2" else "memory.limit_in_bytes"
        resolved = True
        while True:
            try:
                value = (current / name).read_text().strip()
                if value == "max":
                    pass
                elif value.isdecimal() and int(value) > 0:
                    limits.append(int(value))
                else:
                    return 0
            except FileNotFoundError:
                # The true cgroup v2 hierarchy root may omit memory.max when
                # the memory controller is not enabled. Missing files on a
                # service cgroup, bind-mounted subtree, or cgroup v1 mount
                # leave the effective memory ceiling unknown.
                if not (fs_type == "cgroup2" and current == base and mount_root == "/"):
                    return 0
            except OSError:
                return 0
            if current == base:
                break
            current = current.parent
    return min(limits) if resolved else 0


def _worker_effective_cpus() -> int:
    """Conservative effective CPU count from affinity and inherited cgroup quota.

    v2 cpu.max and v1 cpu.cfs_quota_us/period_us are read at each visible
    ancestor of THIS process's cgroup. Missing/invalid resource facts return
    one CPU; an explicit worker count always overrides automatic selection.
    """
    try:
        affinity = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 1)
        affinity = max(1, int(affinity))
        memberships = {}
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            hierarchy, controllers, membership = line.split(":", 2)
            if any(x in (".", "..") for x in membership.split("/")) or not membership.startswith("/"):
                continue
            if hierarchy == "0" and not controllers:
                memberships["cgroup2"] = membership
            if "cpu" in controllers.split(","):
                memberships["cgroup"] = membership
        if not memberships:
            return 1
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    except (OSError, ValueError, IndexError):
        return 1

    def unescape(value):
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)

    quota_cores = []
    observed = False
    for line in mounts:
        if " - " not in line:
            continue
        pre, post = line.split(" - ", 1)
        fields, options = pre.split(), post.split()
        if len(fields) < 5 or len(options) < 3:
            continue
        fs_type = options[0]
        if fs_type not in memberships:
            continue
        if fs_type == "cgroup" and "cpu" not in options[2].split(","):
            continue
        mount_root = unescape(fields[3])
        member = memberships[fs_type]
        root_parts = tuple(x for x in mount_root.split("/") if x)
        member_parts = tuple(x for x in member.split("/") if x)
        if any(x in (".", "..") for x in root_parts) or member_parts[:len(root_parts)] != root_parts:
            continue
        base = Path(unescape(fields[4]))
        current = base.joinpath(*member_parts[len(root_parts):])
        observed = True
        while True:
            try:
                if fs_type == "cgroup2":
                    record = (current / "cpu.max").read_text().split()
                    if len(record) != 2:
                        raise ValueError("invalid cpu.max")
                    raw_quota, raw_period = record
                else:
                    raw_quota = (current / "cpu.cfs_quota_us").read_text().strip()
                    raw_period = (current / "cpu.cfs_period_us").read_text().strip()
                if raw_quota not in ("max", "-1"):
                    quota, period = int(raw_quota), int(raw_period)
                    if quota <= 0 or period <= 0:
                        return 1
                    quota_cores.append(max(1, quota // period))
            except FileNotFoundError:
                # Cgroup v2 has no cpu.max at the TRUE hierarchy root.
                # A bind-mounted subtree root is still a non-root cgroup,
                # where a missing file must fail closed. Only ignore ENOENT
                # for a root-mounted v2 hierarchy; never ignore EACCES.
                if not (fs_type == "cgroup2" and current == base and mount_root == "/"):
                    return 1
            except (OSError, ValueError):
                # Unreadable or malformed non-root quota cannot be proven safe.
                return 1
            if current == base:
                break
            current = current.parent
    if not observed:
        return 1
    return max(1, min([affinity] + quota_cores))


def _worker_count(value) -> int:
    """Bounded opt-in tuning; legacy default remains exactly one worker.

    LPERF measured 100 synthetic Agents and 30 calls on a 10-logical-CPU lab:
    6 workers reduced p95 but had a borderline 503ms run; repeated 8-worker
    runs left margin without changing policy. Auto is *opt-in* and
    deliberately chooses one worker when CPU/memory resources are unknown.
    """
    if isinstance(value, str) and value.strip().lower() == "auto":
        try:
            cpus = _worker_effective_cpus()
        except (OSError, ValueError):
            cpus = 1
        memory_bytes = _worker_memory_limit_bytes()
        if memory_bytes < 2 * 1024 ** 3:
            return 1
        # On the measured 10-core lab, 8 worker processes left more p95
        # margin than 6 under concurrent ALLOW and DENY bursts; keep a
        # higher memory floor and leave the operator's explicit setting alone.
        if cpus >= 10 and memory_bytes >= 4 * 1024 ** 3:
            return min(MAX_WORKERS, 8)
        return min(MAX_WORKERS, 6 if cpus >= 8 else (2 if cpus >= 4 else 1))
    return _clamp_workers(value)


def _run_worker(host, port, root, index, count, rundir) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    bridge = MCPBridge(root=root, auto_agents=False)
    bridge.listen_host = host
    bridge.listen_port = int(port)
    bridge.worker_index = index
    bridge.worker_count = count
    if index == 0:
        bridge.start_job_sweeper()
    bridge._shared_rate = SharedRateLimiter(os.path.join(rundir, "rate.sqlite"))
    bridge.warm_up()
    httpd = _ReusePortServer((host, int(port)), make_handler(bridge))
    httpd._drlink_native_accept = bridge._dispatch_admission.accept
    httpd.serve_forever()


def _run_full_control(path, root) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    import drlink_mcp_full_control as full

    full.serve_full_control(path, runtime=full.FullControlRuntime(policy_root=root))
    threading.Event().wait()


def _supervise(host, port, root, count) -> None:
    """Run ``count`` Bridge workers and the one full-control process; restart what dies.

    Nothing below opens a database, a socket or a thread in this process before it forks,
    so every child starts clean. SIGTERM/SIGINT stop the children and then this process.
    """
    rundir = tempfile.mkdtemp(prefix="drlink-mcp-")
    os.chmod(rundir, 0o700)
    full_control_path = os.path.join(rundir, "fullcontrol.sock")
    os.environ["DRLINK_MCP_FULLCONTROL_SOCKET"] = full_control_path
    resolved_root = root or resolve_root()
    slots: dict = {}
    started: dict = {}
    state = {"stopping": False}

    def spawn(slot: str) -> None:
        pid = os.fork()
        if pid == 0:
            code = 0
            try:
                if slot == "full-control":
                    _run_full_control(full_control_path, resolved_root)
                else:
                    _run_worker(host, port, resolved_root, int(slot), count, rundir)
            except BaseException:
                traceback.print_exc()
                code = 1
            finally:
                os._exit(code)
        slots[slot] = pid
        started[slot] = time.monotonic()

    def request_stop(_signum, _frame) -> None:
        state["stopping"] = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        spawn("full-control")
        for index in range(count):
            spawn(str(index))
        while not state["stopping"]:
            try:
                pid, _status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid == 0:
                time.sleep(0.2)
                continue
            slot = next((name for name, child in slots.items() if child == pid), None)
            if slot is None:
                continue
            # At most one restart per second per slot, so a worker that cannot start does not spin.
            time.sleep(max(0.0, 1.0 - (time.monotonic() - started[slot])))
            if not state["stopping"]:
                spawn(slot)
    finally:
        for pid in list(slots.values()):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + 5.0
        for pid in list(slots.values()):
            while time.monotonic() < deadline:
                try:
                    done, _ = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    break
                if done:
                    break
                time.sleep(0.05)
            else:
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except OSError:
                    pass
        shutil.rmtree(rundir, ignore_errors=True)


def serve(host=DEFAULT_LISTEN, port=DEFAULT_PORT, root=None, workers=None):
    # Refuse to start on an invalid spool retention setting instead of failing later, at the
    # first job completion. This runs before the supervisor forks workers so it cannot crash-loop.
    ai_job_spool_retention_seconds()
    count = _worker_count(os.environ.get("DRLINK_MCP_WORKERS", "1") if workers is None else workers)
    if count > 1:
        _supervise(host, int(port), root, count)
        return
    # Production bridge never starts Server-local Managed Host impersonation loops.
    bridge = MCPBridge(root=root, auto_agents=False)
    bridge.listen_host = host
    bridge.listen_port = int(port)
    bridge.start_job_sweeper()
    httpd = ThreadingHTTPServer((host, int(port)), make_handler(bridge))
    httpd._drlink_native_accept = bridge._dispatch_admission.accept
    httpd.serve_forever()


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Data Relay Link MCP Bridge")
    parser.add_argument("--listen", default=os.environ.get("DRLINK_MCP_LISTEN", DEFAULT_LISTEN))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DRLINK_MCP_PORT", DEFAULT_PORT)))
    parser.add_argument(
        "--workers",
        type=str,
        default=os.environ.get("DRLINK_MCP_WORKERS", "1"),
        help="Bridge worker processes (1..32 or opt-in auto; default 1)",
    )
    args = parser.parse_args(argv)
    try:
        serve(args.listen, args.port, workers=args.workers)
    except ControlPlaneError as exc:
        raise SystemExit("drlink-mcp-bridge: configuration error: %s" % exc)


if __name__ == "__main__":
    main()
